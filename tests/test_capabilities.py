"""Capability checks with real source/manifests and deliberate mutations of their bytes."""
import io
import json
import shutil
import subprocess
import sys
import tarfile
import time
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from skill_scanner.analysis import analyze
from skill_scanner.dependencies import cyclone_dx, dependency_inventory
from skill_scanner.engine import scan
from skill_scanner.engine import stage
from skill_scanner.exports import sarif
from skill_scanner.graph import reference_graph
from skill_scanner.inventory import inventory, parse_manifests, sha256_file
from skill_scanner.store import Store
from skill_scanner.trust import approve, approvals, revoke, verify_load

ROOT = Path(__file__).resolve().parents[1]
NPM = ROOT.parent / "ROP2-wrapper-setup/analysis"


@pytest.fixture
def npm_bundle(tmp_path):
    if not (NPM / "package-lock.json").exists(): pytest.skip("Real local npm lockfile unavailable")
    target = tmp_path / "npm-bundle"
    target.mkdir()
    for name in ("package.json", "package-lock.json"): shutil.copy2(NPM / name, target / name)
    return target


def test_nested_python_inspection_without_extraction(installed, tmp_path):
    helper = installed / "continuous-learning-v2/scripts/instinct-cli.py"
    inner = tmp_path / "helpers.zip"
    with zipfile.ZipFile(inner, "w") as z: z.write(helper, "helper.py")
    outer = tmp_path / "bundle.tar.gz"
    with tarfile.open(outer, "w:gz") as t:
        t.add(installed / "terminal-ops/SKILL.md", arcname="SKILL.md")
        t.add(inner, arcname="helpers.zip")
    bundle = inventory(outer)
    assert bundle["bodies"]["helpers.zip!/helper.py"] == helper.read_text(encoding="utf-8-sig")
    assert any(f["rule"] == "python-execution" and f["path"] == "helpers.zip!/helper.py" for f in analyze(bundle)["findings"])
    assert not (tmp_path / "helper.py").exists()


def test_nested_traversal_blocks_real_archive(installed, tmp_path):
    inner = tmp_path / "inner.zip"
    with zipfile.ZipFile(inner, "w") as z: z.write(installed / "terminal-ops/SKILL.md", "../SKILL.md")
    outer = tmp_path / "outer.zip"
    with zipfile.ZipFile(outer, "w") as z: z.write(inner, "inner.zip")
    report = scan(outer, Store(tmp_path / "db"), rules_only=True)
    assert report["verdict"] == "BLOCK" and not report["coverage"]["complete"]
    assert any(f["path"] == "inner.zip!/../SKILL.md" and f["rule"] == "path-escape" for f in report["findings"])


def test_nested_depth_is_bounded(installed, tmp_path):
    data = (installed / "terminal-ops/SKILL.md").read_bytes()
    name = "SKILL.md"
    for _ in range(6):
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as z: z.writestr(name, data)
        data, name = buffer.getvalue(), "nested.zip"
    archive = tmp_path / "deep.zip"
    archive.write_bytes(data)
    assert any(i["rule"] == "inspection-limit" for i in inventory(archive)["issues"])


def test_corrupt_nested_archive_fails_closed(installed, tmp_path):
    folder = tmp_path / "corrupt"
    folder.mkdir()
    shutil.copy2(installed / "terminal-ops/SKILL.md", folder / "SKILL.md")
    archive = folder / "payload.zip"
    with zipfile.ZipFile(archive, "w") as z: z.write(folder / "SKILL.md", "SKILL.md")
    archive.write_bytes(archive.read_bytes()[:64])
    report = scan(folder, Store(tmp_path / "db"), rules_only=True)
    assert report["verdict"] == "BLOCK"
    assert any(f["rule"] == "archive-unreadable" for f in report["findings"])


def test_actual_npm_lock_and_sbom(npm_bundle, tmp_path):
    bundle = inventory(npm_bundle)
    deps = dependency_inventory(bundle)
    lock = json.loads((NPM / "package-lock.json").read_text())
    pkg = lock["packages"]["node_modules/iced-x86"]
    component = next(c for c in deps["components"] if c["resolved"])
    assert component["name"] == "iced-x86" and component["version"] == pkg["version"]
    assert component["integrity"] == [pkg["integrity"]]
    assert not any(f["rule"] in {"lock-integrity-missing", "lock-manifest-drift"} for f in deps["findings"])
    report = scan(npm_bundle, Store(tmp_path / "db"), rules_only=True)
    bom = cyclone_dx(report)
    assert bom["serialNumber"] == "urn:uuid:" + report["id"]
    assert any(c.get("version") == pkg["version"] for c in bom["components"])


def test_lock_hash_removal_and_manifest_drift(npm_bundle):
    path = npm_bundle / "package-lock.json"
    lock = json.loads(path.read_text())
    resolved = lock["packages"]["node_modules/iced-x86"]
    del resolved["integrity"]
    lock["packages"][""]["dependencies"]["iced-x86"] = resolved["version"]
    path.write_text(json.dumps(lock))
    rules = {f["rule"] for f in dependency_inventory(inventory(npm_bundle))["findings"]}
    assert {"lock-integrity-missing", "lock-manifest-drift"} <= rules


def test_missing_locked_package_is_not_complete(npm_bundle):
    path = npm_bundle / "package-lock.json"
    lock = json.loads(path.read_text())
    del lock["packages"]["node_modules/iced-x86"]
    path.write_text(json.dumps(lock))
    result = dependency_inventory(inventory(npm_bundle))
    assert not result["complete"]
    assert any(f["rule"] == "lock-package-missing" for f in result["findings"])


def test_real_python_dependency_declarations(tmp_path):
    bundle = tmp_path / "project"
    bundle.mkdir()
    shutil.copy2(ROOT / "pyproject.toml", bundle / "pyproject.toml")
    result = dependency_inventory(inventory(bundle))
    assert {c["name"] for c in result["components"]} == {"blake3", "pyyaml", "tree-sitter", "tree-sitter-javascript", "tree-sitter-bash", "cryptography", "packaging"}
    assert all(c["version"] and not c["resolved"] for c in result["components"])


@pytest.fixture
def source_bundle(tmp_path):
    target = tmp_path / "source-bundle"
    target.mkdir()
    shutil.copy2(ROOT / "pyproject.toml", target / "pyproject.toml")
    code = target / "skill_scanner"
    code.mkdir()
    for source in (ROOT / "skill_scanner").glob("*.py"): shutil.copy2(source, code / source.name)
    return target


def test_import_graph_and_real_entrypoint(source_bundle):
    bundle = inventory(source_bundle)
    manifests, errors = parse_manifests(bundle["bodies"])
    graph = reference_graph(bundle, manifests)
    assert not errors
    assert any(e["source"] == "skill_scanner/engine.py" and e["target"] == "skill_scanner/analysis.py" for e in graph["edges"])
    assert any(e["declared"] == "skill_scanner.cli:main" and e["target"] == "skill_scanner/cli.py" for e in graph["entrypoints"])
    assert not any(f["rule"] in {"entrypoint-missing", "reference-missing"} for f in graph["findings"])


def test_deleted_module_breaks_entrypoint(source_bundle):
    (source_bundle / "skill_scanner/cli.py").unlink()
    bundle = inventory(source_bundle)
    graph = reference_graph(bundle, parse_manifests(bundle["bodies"])[0])
    assert any(f["rule"] == "entrypoint-missing" for f in graph["findings"])


def test_sarif_actual_findings_with_traces(installed, tmp_path):
    report = scan(installed / "council-multi-model", Store(tmp_path / "db"), rules_only=True)
    output = sarif(report)
    run = output["runs"][0]
    assert len(run["results"]) == len(report["findings"])
    assert any(r.get("codeFlows") for r in run["results"])
    assert run["properties"]["bundleDigest"] == report["digest"]
    assert {r["ruleId"] for r in run["results"]} == {f["rule"] for f in report["findings"]}


def test_approval_load_change_and_revocation(installed, tmp_path):
    source = tmp_path / "skill"
    shutil.copytree(installed / "terminal-ops", source)
    store = Store(tmp_path / "db")
    report = scan(source, store, rules_only=True)
    expiry = (datetime.now(timezone.utc) + timedelta(days=1)).isoformat()
    approval = approve(store, report["id"], expiry, "Reviewed exact local skill contents for this runtime")
    assert verify_load(store, source, approval["id"])["verdict"] == "ALLOW"
    shutil.copy2(installed / "security-review/SKILL.md", source / "SKILL.md")
    changed = verify_load(store, source, approval["id"])
    assert changed["verdict"] == "BLOCK" and any("differs" in r for r in changed["reasons"])
    revoke(store, approval["id"], "Revoking this approval after the source changed")
    assert approvals(store)[0]["revoked"]
    assert "Approval revoked" in verify_load(store, source, approval["id"])["reasons"]
    assert store.verify()["valid"]


def test_real_approval_expiration(installed, tmp_path):
    store = Store(tmp_path / "db")
    report = scan(installed / "terminal-ops", store, rules_only=True)
    expiry = datetime.now(timezone.utc) + timedelta(seconds=1)
    approval = approve(store, report["id"], expiry.isoformat(), "Time-limited review of this existing local skill")
    # Real clock expiry, no patched time source.
    time.sleep(max(0, (expiry - datetime.now(timezone.utc)).total_seconds()) + .03)
    assert "Approval expired" in verify_load(store, installed / "terminal-ops", approval["id"])["reasons"]


def test_blocked_assessment_cannot_be_approved(installed, tmp_path):
    store = Store(tmp_path / "db")
    report = scan(installed / "security-review", store, rules_only=True)
    with pytest.raises(ValueError, match="Only complete ALLOW"):
        approve(store, report["id"], (datetime.now(timezone.utc) + timedelta(days=1)).isoformat(), "Attempt to approve the actual blocked assessment")


def test_staging_rejects_modified_report(installed, tmp_path):
    store = Store(tmp_path / "db")
    report = scan(installed / "security-review", store, rules_only=True)
    report["verdict"] = "ALLOW"
    with pytest.raises(ValueError, match="exact audited"):
        stage(report, store, tmp_path / "active", install=True)


def test_cli_export_and_preload_exit(installed, tmp_path):
    store = Store(tmp_path / "db")
    report = scan(installed / "terminal-ops", store, rules_only=True)
    cmd = [sys.executable, str(ROOT / "launch.py"), "--data", str(store.directory)]
    out = tmp_path / "report.sarif.json"
    result = subprocess.run([*cmd, "export", report["id"], "--format", "sarif", "--output", str(out)], capture_output=True, timeout=30)
    assert result.returncode == 0 and json.loads(out.read_text())["version"] == "2.1.0"
    again = subprocess.run([*cmd, "export", report["id"], "--format", "sarif", "--output", str(out)], capture_output=True, timeout=30)
    assert again.returncode == 4  # Never silently overwrite existing evidence.
    denied = subprocess.run([*cmd, "verify-load", str(installed / "terminal-ops"), "--approval", "unknown"], capture_output=True, timeout=30)
    assert denied.returncode == 3 and json.loads(denied.stdout)["verdict"] == "BLOCK"
