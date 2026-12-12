"""Exercise the CLI against audited scans and real installed skill files."""

import json
import shutil
import subprocess
import sys
from pathlib import Path

from skill_scanner.engine import scan, stage
from skill_scanner.store import Store


ROOT = Path(__file__).resolve().parents[1]


def run_cli(store, *args):
    result = subprocess.run(
        [sys.executable, str(ROOT / "launch.py"), "--data", str(store.directory), *map(str, args)],
        capture_output=True, timeout=30,
    )
    return result.returncode, json.loads(result.stdout or result.stderr)


def test_drift_reports_changes_without_another_scan(installed, tmp_path):
    source = tmp_path / "skill"
    shutil.copytree(installed / "terminal-ops", source)
    store = Store(tmp_path / "db")
    report = scan(source, store, rules_only=True)
    assert run_cli(store, "check-drift", report["id"])[0] == 0
    shutil.copy2(installed / "security-review/SKILL.md", source / "SKILL.md")

    code, result = run_cli(store, "check-drift", report["id"])
    assert code == 3 and result["changed"] == ["SKILL.md"]
    assert run_cli(store, "check-drift", report["id"], "--path", installed / "terminal-ops")[0] == 0
    assert len(store.list()) == 1


def test_snapshot_detects_payload_and_metadata_changes(installed, tmp_path):
    store = Store(tmp_path / "db")
    report = scan(installed / "terminal-ops", store, rules_only=True)
    snapshot = stage(report, store, tmp_path / "active", install=True)
    code, result = run_cli(store, "verify-snapshot", snapshot["destination"])
    assert code == 0 and result["stage"] == "install"
    shutil.copy2(installed / "security-review/SKILL.md", Path(snapshot["payload"]) / "SKILL.md")
    code, result = run_cli(store, "verify-snapshot", snapshot["destination"])
    assert code == 3 and result["changed"] == ["SKILL.md"]
    metadata = Path(snapshot["destination"]) / "assessment.json"
    altered = {**report, "verdict": "BLOCK"}
    metadata.write_text(json.dumps(altered), encoding="utf-8")
    code, result = run_cli(store, "verify-snapshot", snapshot["destination"])
    assert code == 4 and "differs from" in result["error"]


def test_retained_audit_head_detects_rollback(installed, tmp_path):
    store = Store(tmp_path / "db")
    scan(installed / "terminal-ops", store, rules_only=True)
    checkpoint = store.verify()["head"]
    backup = Store(tmp_path / "old")
    shutil.copy2(store.db, backup.db)
    shutil.copy2(store.audit, backup.audit)
    scan(installed / "security-review", store, rules_only=True)
    latest = store.verify()["head"]

    code, result = run_cli(store, "verify-audit", "--retained-head", checkpoint)
    assert code == 0 and result["entries_since_checkpoint"] == 1
    assert run_cli(backup, "verify-audit")[0] == 0
    code, result = run_cli(backup, "verify-audit", "--retained-head", latest)
    assert code == 4 and "absent" in result["error"]


def test_corpus_threshold_uses_current_run_only(installed, tmp_path):
    store = Store(tmp_path / "db")
    clean, mixed, empty = (tmp_path / name for name in ("clean", "mixed", "empty"))
    for folder in (clean, mixed, empty):
        folder.mkdir()
    shutil.copytree(installed / "terminal-ops", clean / "terminal-ops")
    shutil.copytree(installed / "security-review", mixed / "security-review")
    code, result = run_cli(store, "corpus", mixed, "--rules-only", "--fail-on", "QUARANTINE")
    assert code in {2, 3} and result["scans"] == 1
    code, result = run_cli(store, "corpus", clean, "--rules-only", "--fail-on", "QUARANTINE")
    assert code == 0 and result["run_verdicts"] == {"ALLOW": 1, "QUARANTINE": 0, "BLOCK": 0}
    code, result = run_cli(store, "corpus", empty, "--rules-only", "--fail-on", "BLOCK")
    assert code == 3 and result["scans"] == 0
