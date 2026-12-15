"""Real MCP Go requirements, proxy ZIP bytes, and committed OpenSLO workspace."""
import hashlib
import io
import json
import shutil
import zipfile
from pathlib import Path

import pytest

from skill_scanner.artifact_bytes import read_artifact
from skill_scanner.dependencies import dependency_inventory
from skill_scanner.go_modules import go_directives, h1_zip, inspect_go_workspace
from skill_scanner.inventory import inventory
from skill_scanner.advisories import import_advisory, query_advisories
from skill_scanner.engine import scan
from skill_scanner.store import Store
from skill_scanner.cli import main

CORPUS = Path(__file__).parent / "corpus"


@pytest.fixture
def project(tmp_path):
    target = tmp_path / "project"
    target.mkdir()
    for name in ("go.mod", "go.sum"):
        shutil.copyfile(CORPUS / "go-modules" / name, target / name)
    shutil.copytree(CORPUS / "go-artifacts/proxy", target / "proxy")
    return target


def inspect(project):
    return dependency_inventory(inventory(project))


def archive(project):
    return project / "proxy/github.com/google/uuid/@v/v1.6.0.zip"


def test_real_go_requirements_checksums_and_content_tree_binding(project):
    proof = json.loads((CORPUS / "go-modules/provenance.json").read_text(encoding="utf-8-sig"))
    for name, digest in proof["files"].items():
        assert hashlib.sha256((CORPUS / "go-modules" / name).read_bytes()).hexdigest() == digest
    result = inspect(project)
    row = result["go_modules"][0]
    assert row["complete"] and result["complete"]
    assert row["module"] == "github.com/mark3labs/mcp-go"
    assert len(row["requires"]) == 14 and len(row["checksums"]) == 42
    assert len(row["artifacts"]) == 2 and all(r["status"] == "matched" for r in row["artifacts"])
    assert not row["build_list_verified"]
    assert all(not c["resolved"] for c in result["components"])


def test_recompressing_module_zip_preserves_go_h1(project):
    target = archive(project)
    original = target.read_bytes()
    with zipfile.ZipFile(io.BytesIO(original)) as source, zipfile.ZipFile(target, "w", zipfile.ZIP_STORED) as output:
        for entry in source.infolist():
            output.writestr(entry.filename, source.read(entry))
    assert target.read_bytes() != original
    assert inspect(project)["go_modules"][0]["artifacts"][0]["status"] == "matched"


@pytest.mark.parametrize("kind", ["zip", "mod"])
def test_changed_go_artifact_content_is_blocked(project, kind):
    if kind == "zip":
        target = archive(project)
        with zipfile.ZipFile(target) as source:
            members = {e.filename: source.read(e) for e in source.infolist()}
        key = next(iter(members))
        members[key] += b"\n"
        with zipfile.ZipFile(target, "w") as output:
            for name, body in members.items():
                output.writestr(name, body)
    else:
        target = archive(project).with_suffix(".mod")
        target.write_bytes(target.read_bytes() + b"\n")
    result = inspect(project)
    assert not result["complete"]
    assert any(f["rule"] == "go-artifact-mismatch" for f in result["findings"])


@pytest.mark.parametrize("mutation", ["hash", "duplicate", "missing", "module", "version", "directive", "escape"])
def test_go_invalid_pins_and_directives_are_explicit(project, mutation):
    sums = project / "go.sum"
    mod = project / "go.mod"
    if mutation == "hash":
        sums.write_text(sums.read_text().replace("h1:", "h1:x", 1))
    elif mutation == "duplicate":
        sums.write_text(sums.read_text() + sums.read_text().splitlines()[0] + "\n")
    elif mutation == "missing":
        sums.unlink()
    elif mutation == "module":
        mod.write_text(mod.read_text() + "\nmodule duplicate\n")
    elif mutation == "version":
        mod.write_text(mod.read_text().replace("v1.6.0", "latest", 1))
    elif mutation == "directive":
        mod.write_text(mod.read_text() + "\nunknown-value off\n")
    else:
        mod.write_text(mod.read_text() + "\nreplace github.com/google/uuid => ../outside\n")
    assert not inspect(project)["complete"]


def test_module_zip_in_outer_archive_is_verified_without_extraction(project, tmp_path):
    target = tmp_path / "outer.zip"
    with zipfile.ZipFile(target, "w") as output:
        for path in project.rglob("*"):
            if path.is_file():
                output.write(path, path.relative_to(project).as_posix())
    result = inspect(target)
    assert result["go_modules"][0]["complete"]
    assert len(result["go_modules"][0]["artifacts"]) == 2


def test_artifact_reader_rejects_source_changes_since_inventory(project):
    bundle = inventory(project)
    path = archive(project)
    virtual = path.relative_to(project).as_posix()
    assert read_artifact(bundle, virtual) == path.read_bytes()
    path.write_bytes(path.read_bytes() + b"\n")
    with pytest.raises(ValueError, match="changed"):
        read_artifact(bundle, virtual)


def workspace(bundle):
    findings = []
    row = inspect_go_workspace(bundle, "go.work", lambda rule, *args, **kwargs: findings.append(rule))
    return row, findings


def test_actual_workspace_member_identities_and_provenance():
    root = CORPUS / "go-workspace-openslo"
    proof = json.loads((root / "provenance.json").read_text(encoding="utf-8-sig"))
    for name, digest in proof["files"].items():
        assert hashlib.sha256((root / name).read_bytes()).hexdigest() == digest
    row, findings = workspace(inventory(root))
    assert row["complete"] and len(row["modules"]) == 2 and not findings


@pytest.mark.parametrize("mutation", ["missing", "escape", "duplicate"])
def test_workspace_missing_escaping_or_duplicate_members_are_blocked(mutation):
    bundle = inventory(CORPUS / "go-workspace-openslo")
    if mutation == "missing":
        bundle["bodies"].pop("internal/cmd/objectdoc/go.mod")
    elif mutation == "escape":
        bundle["bodies"]["go.work"] += "\nuse ../outside\n"
    else:
        bundle["bodies"]["go.work"] += "\nuse .\n"
    row, findings = workspace(bundle)
    assert not row["complete"] and findings


def test_real_go_advisory_and_declared_requirement_scan(project, tmp_path):
    root = CORPUS / "go-advisory"
    proof = json.loads((root / "provenance.json").read_text(encoding="utf-8-sig"))
    source = root / proof["filename"]
    assert hashlib.sha256(source.read_bytes()).hexdigest() == proof["sha256"]
    store = Store(tmp_path / "advisories")
    import_advisory(store, source, proof["source"])
    assert query_advisories(store, "golang", proof["module"], "v0.14.0")["records"][0]["affected"] is True
    assert query_advisories(store, "go", proof["module"], "0.39.0")["records"][0]["affected"] is False
    report = scan(project, store, rules_only=True, advisories=True)
    assert any(f["rule"] == "known-vulnerable-dependency" and proof["id"] in f["detail"] for f in report["findings"])
    assert not report["dependencies"]["go_modules"][0]["build_list_verified"]


def test_go_hash_rejects_newline_paths(project):
    with zipfile.ZipFile(archive(project)) as source:
        entry = source.infolist()[0]
        body = source.read(entry)
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as output:
        output.writestr(entry.filename + "\n", body)
    with pytest.raises(ValueError):
        h1_zip(stream.getvalue(), "github.com/google/uuid", "v1.6.0")


def test_strict_go_policy_requires_all_declared_module_artifacts(project, tmp_path, capsys):
    profile = tmp_path / "policy.json"
    profile.write_text(json.dumps({"version": 1, "name": "Real module artifact gate", "require_go_artifacts": True}))
    report = scan(project, Store(tmp_path / "audit"), rules_only=True, profile=profile)
    assert report["dependencies"]["go_modules"][0]["require_artifacts"]
    assert report["verdict"] == "BLOCK" and any(f["rule"] == "go-artifact-required-missing" for f in report["findings"])
    status = main(["--data", str(tmp_path / "cli"), "scan", str(project), "--rules-only", "--require-go-artifacts"])
    result = json.loads(capsys.readouterr().out)
    assert status == 3 and result["dependencies"]["go_modules"][0]["require_artifacts"]


def test_strict_go_policy_accepts_supplied_real_module_subset(project):
    # Explicitly reduce the actual module manifest to its one supplied module; no MVS build claim.
    path = project / "go.mod"
    records = go_directives(path.read_text())
    retained = [" ".join([key, *values]) for key, values, _ in records if key in {"module", "go"} or key == "require" and values[0] == "github.com/google/uuid"]
    path.write_text("\n".join(retained) + "\n")
    result = dependency_inventory(inventory(project), require_go_artifacts=True)
    assert result["complete"] and len(result["go_modules"][0]["artifacts"]) == 2
    archive(project).unlink()
    assert not dependency_inventory(inventory(project), require_go_artifacts=True)["complete"]


def test_strict_go_policy_does_not_accept_an_empty_module_inventory(tmp_path):
    result = dependency_inventory(inventory(tmp_path), require_go_artifacts=True)
    assert not result["complete"] and any(f["rule"] == "go-module-required" for f in result["findings"])


def test_strict_go_policy_cannot_be_bypassed_by_local_replacement(project):
    local = project / "local-uuid"
    local.mkdir()
    shutil.copyfile(archive(project).with_suffix(".mod"), local / "go.mod")
    path = project / "go.mod"
    path.write_text(path.read_text() + "\nreplace github.com/google/uuid => ./local-uuid\n")
    result = dependency_inventory(inventory(project), require_go_artifacts=True)
    assert not result["complete"] and any(f["rule"] == "go-artifact-pin-required" for f in result["findings"])


def test_go_artifacts_from_sibling_modules_do_not_satisfy_root_policy(project):
    sibling = project / "sibling"
    sibling.mkdir()
    for name in ("go.mod", "go.sum"):
        shutil.copyfile(project / name, sibling / name)
    shutil.move(project / "proxy", sibling / "proxy")
    result = dependency_inventory(inventory(project), require_go_artifacts=True)
    root = next(row for row in result["go_modules"] if row["path"] == "go.mod")
    child = next(row for row in result["go_modules"] if row["path"] == "sibling/go.mod")
    assert root["artifacts"] == [] and len(child["artifacts"]) == 2
