"""Published source archives with independent retained lock pins and explicit mutations."""
import hashlib
import io
import json
import shutil
import tarfile
import zipfile
from pathlib import Path

import pytest

from skill_scanner.dependencies import dependency_inventory
from skill_scanner.inventory import inventory
from skill_scanner.source_packages import inspect_source_packages, verify_source_artifacts

CORPUS = Path(__file__).parent / "corpus"


@pytest.fixture(params=["sdist", "crate"])
def project(request, tmp_path):
    proof = json.loads((CORPUS / request.param / "provenance.json").read_text(encoding="utf-8-sig"))
    target = tmp_path / request.param
    target.mkdir()
    shutil.copyfile(CORPUS / request.param / proof["filename"], target / proof["filename"])
    if request.param == "crate":
        shutil.copyfile(CORPUS / "cargo/Cargo.lock", target / "Cargo.lock")
    else:
        (target / "requirements.txt").write_text("packaging==26.2 --hash=sha256:" + proof["sha256"] + "\n")
    return target


def archive(project):
    return next(p for p in project.iterdir() if p.name.endswith((".crate", ".tar.gz")))


def inspect(project):
    bundle = inventory(project)
    findings = []
    def add(rule, *args, **kwargs):
        findings.append(rule)
    sources = inspect_source_packages(bundle, add)
    dependencies = dependency_inventory(bundle, source_packages=sources)
    bindings = verify_source_artifacts(bundle, sources, dependencies, add)
    return sources, dependencies, bindings, findings


def repack(path, transform=lambda members: members):
    with tarfile.open(path) as source:
        members = {member.name: source.extractfile(member).read() for member in source if member.isfile()}
    members = transform(members)
    with tarfile.open(path, "w:gz") as output:
        for name, body in members.items():
            member = tarfile.TarInfo(name)
            member.size = len(body)
            output.addfile(member, io.BytesIO(body))


def test_real_source_identity_license_provenance_and_lock_binding(project):
    proof = json.loads((CORPUS / project.name / "provenance.json").read_text(encoding="utf-8-sig"))
    assert hashlib.sha256(archive(project).read_bytes()).hexdigest() == proof["sha256"]
    sources, dependencies, bindings, findings = inspect(project)
    kind = "sdists" if project.name == "sdist" else "crates"
    row = sources[kind][0]
    assert row["metadata_valid"] and row["requires_build"]
    assert bindings["complete"] and bindings["bindings"][0]["status"] == "matched"
    assert "source-package-build-required" in findings
    assert any(("sdist-metadata" if kind == "sdists" else "crate-metadata") in c["origins"] for c in dependencies["components"])


def test_repacked_source_bytes_do_not_match_original_lock_pin(project):
    repack(archive(project))
    sources, _, bindings, findings = inspect(project)
    assert any(row["metadata_valid"] for rows in sources.values() for row in rows)
    assert not bindings["complete"] and "source-artifact-pin-mismatch" in findings


@pytest.mark.parametrize("mutation", ["identity", "outside-root", "duplicate"])
def test_source_metadata_and_layout_failures_are_reported(project, mutation):
    def transform(members):
        key = next(name for name in members if name.endswith("/PKG-INFO" if project.name == "sdist" else "/Cargo.toml"))
        if mutation == "outside-root":
            members["outside.txt"] = members[key]
        elif project.name == "sdist":
            members[key] = members[key].replace(b"Version: 26.2", b"Version: 26.3", 1) if mutation == "identity" else b"Name: duplicate\n" + members[key]
        else:
            members[key] = members[key].replace(b'version = "2.0.1"', b'version = "2.0.2"', 1) if mutation == "identity" else members[key] + b'\n[package]\nname="duplicate"\n'
        return members
    repack(archive(project), transform)
    sources, _, _, findings = inspect(project)
    assert all(not row["metadata_valid"] for rows in sources.values() for row in rows)
    assert set(findings) & {"sdist-metadata-invalid", "sdist-layout-invalid", "crate-metadata-invalid", "crate-layout-invalid"}


def test_dynamic_source_identity_and_missing_license_are_invalid(tmp_path):
    proof = json.loads((CORPUS / "sdist/provenance.json").read_text(encoding="utf-8-sig"))
    for mutation in ("dynamic", "license"):
        folder = tmp_path / mutation
        folder.mkdir()
        path = folder / proof["filename"]
        shutil.copyfile(CORPUS / "sdist" / proof["filename"], path)
        def transform(members):
            key = next(name for name in members if name.endswith("/PKG-INFO"))
            if mutation == "dynamic":
                members[key] = b"Dynamic: Requires-Dist, Version\n" + members[key]
            else:
                members.pop(next(name for name in members if name.endswith("/LICENSE")))
            return members
        repack(path, transform)
        assert "sdist-metadata-invalid" in inspect(folder)[3]


def test_invalid_crate_vcs_provenance_is_not_trusted(tmp_path):
    proof = json.loads((CORPUS / "crate/provenance.json").read_text(encoding="utf-8-sig"))
    target = tmp_path / proof["filename"]
    shutil.copyfile(CORPUS / "crate" / proof["filename"], target)
    def transform(members):
        name = next(n for n in members if n.endswith("/.cargo_vcs_info.json"))
        value = json.loads(members[name])
        value["path_in_vcs"] = "../outside"
        members[name] = json.dumps(value).encode()
        return members
    repack(target, transform)
    assert "crate-vcs-invalid" in inspect(tmp_path)[3]


@pytest.mark.parametrize("algorithm", ["sha384", "sha512"])
def test_real_sdist_bytes_support_stronger_requirement_hashes(tmp_path, algorithm):
    proof = json.loads((CORPUS / "sdist/provenance.json").read_text(encoding="utf-8-sig"))
    target = tmp_path / proof["filename"]
    shutil.copyfile(CORPUS / "sdist" / proof["filename"], target)
    digest = hashlib.new(algorithm, target.read_bytes()).hexdigest()
    (tmp_path / "requirements.txt").write_text("packaging==26.2 --hash=" + algorithm + ":" + digest)
    assert inspect(tmp_path)[2]["bindings"][0]["status"] == "matched"


def test_source_artifact_pins_do_not_cross_nested_archive_contexts(project, tmp_path):
    inner = tmp_path / "vendor.zip"
    with zipfile.ZipFile(inner, "w") as output:
        output.write(archive(project), archive(project).name)
    outer = tmp_path / "outer.zip"
    declaration = project / ("Cargo.lock" if project.name == "crate" else "requirements.txt")
    with zipfile.ZipFile(outer, "w") as output:
        output.write(inner, inner.name)
        output.write(declaration, declaration.name)
    assert inspect(outer)[2]["bindings"] == []
