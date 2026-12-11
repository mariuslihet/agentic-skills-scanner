"""Real source refactoring, real manifests, actual audit stores and CLI boundaries."""
import ast
import json
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

from skill_scanner.engine import scan
from skill_scanner.evidence import create_evidence, verify_evidence
from skill_scanner.flow import interprocedural_flow
from skill_scanner.inventory import inventory, sha256_file
from skill_scanner.profiles import domain_matches, load_profile
from skill_scanner.store import Store
from skill_scanner.upgrades import upgrade_decision

ROOT = Path(__file__).resolve().parents[1]
NPM = ROOT.parent / "ROP2-wrapper-setup/analysis"


def test_actual_function_split_preserves_cross_file_taint(installed, tmp_path):
    # Refactor existing real helper code into two modules; do not manufacture a payload.
    original = (installed / "continuous-learning-v2/scripts/instinct-cli.py").read_text(encoding="utf-8-sig")
    tree = ast.parse(original)
    function = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "_main_worktree_root")
    imports = [n for n in tree.body if isinstance(n, (ast.Import, ast.ImportFrom))]
    helper = "\n".join(ast.get_source_segment(original, n) for n in imports) + "\n\n" + ast.get_source_segment(original, function) + "\n"
    lines = original.splitlines(keepends=True)
    for i in range(function.lineno - 1, function.end_lineno): lines[i] = "\n"
    insertion = max((n.end_lineno for n in imports), default=0)
    lines.insert(insertion, "\nfrom helper import _main_worktree_root\n")
    (tmp_path / "caller.py").write_text("".join(lines), encoding="utf-8")
    (tmp_path / "helper.py").write_text(helper, encoding="utf-8")
    shutil.copy2(installed / "terminal-ops/SKILL.md", tmp_path / "SKILL.md")
    result = interprocedural_flow(inventory(tmp_path))
    assert result["complete"]
    cross = [f for f in result["flows"] if f["path"] == "helper.py" and f["cross_file"]]
    assert cross and any(t["path"] == "caller.py" for f in cross for t in f["trace"])
    assert any(f["rule"] == "cross-file-tainted-sink" for f in result["findings"])


def test_existing_functions_have_parameter_call_traces(installed):
    bundle = inventory(installed / "continuous-learning-v2")
    result = interprocedural_flow(bundle)
    assert result["complete"] and result["functions"] > 100
    assert any(t["reason"].startswith("Local call") for flow in result["flows"] for t in flow["trace"])
    assert all(t["path"] in bundle["bodies"] for flow in result["flows"] for t in flow["trace"])


def test_offline_profile_and_nonwaivable_denial(installed, tmp_path):
    store = Store(tmp_path / "db")
    profile = ROOT / "profiles/offline.yaml"
    clean = scan(installed / "terminal-ops", store, rules_only=True, profile=profile)
    assert clean["verdict"] == "ALLOW"
    risky = scan(installed / "security-review", store, rules_only=True, profile=profile)
    denied = next(f for f in risky["findings"] if f["rule"] == "profile-capability-denied")
    assert denied["mandatory"] and risky["verdict"] == "BLOCK"
    store.waive(risky["digest"], denied["rule"], "2027-01-01T00:00:00+00:00", "Verify that operator profile denials cannot be waived")
    again = scan(installed / "security-review", store, rules_only=True, profile=profile)
    assert all(not f["waived"] for f in again["findings"] if f["rule"].startswith("profile-"))


def test_gpu_required_profile_rejects_rules_only(installed, tmp_path):
    report = scan(installed / "terminal-ops", Store(tmp_path / "db"), rules_only=True, profile=ROOT / "profiles/gpu-review.yaml")
    assert report["verdict"] == "BLOCK"
    assert any(f["rule"] == "profile-gpu-review-required" for f in report["findings"])


def test_domain_matching_has_hostname_boundaries():
    assert domain_matches("registry.npmjs.org", "registry.npmjs.org")
    assert domain_matches("registry.npmjs.org", "*.npmjs.org")
    assert not domain_matches("npmjs.org", "*.npmjs.org")
    assert not domain_matches("registry.npmjs.org.evil.invalid", "registry.npmjs.org")


def test_profile_dependency_and_egress_rules(tmp_path):
    if not NPM.exists(): pytest.skip("Real local npm metadata unavailable")
    bundle = tmp_path / "bundle"
    bundle.mkdir()
    for name in ("package.json", "package-lock.json"): shutil.copy2(NPM / name, bundle / name)
    profile = tmp_path / "profile.json"
    lock = json.loads((NPM / "package-lock.json").read_text())
    version = lock["packages"]["node_modules/iced-x86"]["version"]
    profile.write_text(json.dumps({"version": 1, "name": "Actual locked package boundary", "deny_dependencies": ["npm:iced-x86@" + version], "allow_domains": []}))
    report = scan(bundle, Store(tmp_path / "db"), rules_only=True, profile=profile)
    assert report["verdict"] == "BLOCK"
    assert {"profile-dependency-denied", "profile-egress-denied"} <= {f["rule"] for f in report["findings"]}


def test_invalid_profile_is_rejected(tmp_path):
    path = tmp_path / "invalid.json"
    path.write_text(json.dumps({"version": 1, "name": "Invalid operator policy", "allow_domains": ["https://registry.npmjs.org"]}))
    with pytest.raises(ValueError, match="Domain patterns"): load_profile(path)
    path.write_text(json.dumps({"version": 1, "name": "Unknown option", "permit_everything": True}))
    with pytest.raises(ValueError, match="unsupported"): load_profile(path)


def test_unchanged_upgrade_is_allowed(installed, tmp_path):
    store = Store(tmp_path / "db")
    before = scan(installed / "terminal-ops", store, rules_only=True)
    after = scan(installed / "terminal-ops", store, rules_only=True)
    result = upgrade_decision(store, before["id"], after["id"])
    assert result["verdict"] == "ALLOW" and not result["regressions"]
    assert store.verify()["valid"]


def test_upgrade_detects_real_dependencies_and_endpoints(installed, tmp_path):
    if not NPM.exists(): pytest.skip("Real local npm metadata unavailable")
    source = tmp_path / "skill"
    shutil.copytree(installed / "terminal-ops", source)
    store = Store(tmp_path / "db")
    before = scan(source, store, rules_only=True)
    for name in ("package.json", "package-lock.json"): shutil.copy2(NPM / name, source / name)
    after = scan(source, store, rules_only=True)
    result = upgrade_decision(store, before["id"], after["id"])
    assert result["verdict"] == "BLOCK"
    assert {"egress-added", "dependencies-added-or-updated"} <= {r["kind"] for r in result["regressions"]}


def test_upgrade_rejects_operator_policy_change(installed, tmp_path):
    store = Store(tmp_path / "db")
    before = scan(installed / "terminal-ops", store, rules_only=True)
    after = scan(installed / "terminal-ops", store, rules_only=True, profile=ROOT / "profiles/offline.yaml")
    assert after["verdict"] == "ALLOW"
    assert any(r["kind"] == "operator-policy-changed" for r in upgrade_decision(store, before["id"], after["id"])["regressions"])


def test_evidence_pack_pin_and_member_integrity(installed, tmp_path):
    store = Store(tmp_path / "db")
    report = scan(installed / "terminal-ops", store, rules_only=True)
    output = tmp_path / "evidence.zip"
    created = create_evidence(store, report["id"], output)
    verified = verify_evidence(output, created["sha256"], created["audit_head"])
    assert verified["valid"] and verified["bundle_digest"] == report["digest"]
    with pytest.raises(ValueError, match="SHA-256 pin"):
        verify_evidence(output, sha256_file(installed / "terminal-ops/SKILL.md"))
    changed = tmp_path / "changed.zip"
    with zipfile.ZipFile(output) as original, zipfile.ZipFile(changed, "w") as edited:
        for name in original.namelist():
            data = original.read(name)
            if name == "findings.sarif.json": data += b"\n"
            edited.writestr(name, data)
    with pytest.raises(ValueError, match="member digest"):
        verify_evidence(changed, sha256_file(changed))


def test_cli_evidence_verification_needs_no_database(installed, tmp_path):
    store = Store(tmp_path / "db")
    report = scan(installed / "terminal-ops", store, rules_only=True)
    output = tmp_path / "evidence.zip"
    created = create_evidence(store, report["id"], output)
    unused = tmp_path / "unavailable-db"
    result = subprocess.run([sys.executable, str(ROOT / "launch.py"), "--data", str(unused), "verify-evidence", str(output), "--sha256", created["sha256"]], capture_output=True, timeout=30)
    assert result.returncode == 0 and json.loads(result.stdout)["valid"]
    assert not unused.exists()


def test_cli_upgrade_gate_stages_only_allowed_candidate(installed, tmp_path):
    store = Store(tmp_path / "db")
    before = scan(installed / "terminal-ops", store, rules_only=True)
    cmd = [sys.executable, str(ROOT / "launch.py"), "--data", str(store.directory)]
    accepted = subprocess.run([*cmd, "upgrade-gate", str(installed / "terminal-ops"), "--baseline", before["id"], "--rules-only", "--install-to", str(tmp_path / "active")], capture_output=True, timeout=30)
    assert accepted.returncode == 0, accepted.stderr
    result = json.loads(accepted.stdout)
    assert inventory(result["staging"]["payload"])["sha256"] == before["digest"]
    rejected = subprocess.run([*cmd, "upgrade-gate", str(installed / "security-review"), "--baseline", before["id"], "--rules-only", "--quarantine", str(tmp_path / "held"), "--install-to", str(tmp_path / "denied")], capture_output=True, timeout=30)
    assert rejected.returncode == 3, rejected.stderr
    assert Path(json.loads(rejected.stdout)["staging"]["payload"]).exists()
    assert not (tmp_path / "denied").exists()


def test_cli_packages_audited_evidence(installed, tmp_path):
    store = Store(tmp_path / "db")
    report = scan(installed / "terminal-ops", store, rules_only=True)
    path = tmp_path / "portable-evidence.zip"
    result = subprocess.run([sys.executable, str(ROOT / "launch.py"), "--data", str(store.directory), "pack-evidence", report["id"], "--output", str(path)], capture_output=True, timeout=30)
    assert result.returncode == 0, result.stderr
    metadata = json.loads(result.stdout)
    assert verify_evidence(path, metadata["sha256"])["valid"]
