"""Real files, actual parsers, SQLite, subprocesses, and HTTP. No test doubles."""
import json
import shutil
import subprocess
import sys
import threading
import urllib.error
import urllib.request
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from skill_scanner.analysis import analyze, redact
from skill_scanner.engine import compare, scan, stage
from skill_scanner.inventory import discover, inventory, sha256_file
from skill_scanner.store import Store
from skill_scanner.webserver import make_server

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize("name", ["terminal-ops", "continuous-learning-v2", "council-multi-model", "security-review", "delivery-gate"])
def test_real_inventory_and_determinism(installed, name):
    first, second = inventory(installed / name), inventory(installed / name)
    assert first["sha256"] == second["sha256"]
    assert len(first["sha256"]) == len(first["blake3"]) == 64
    assert analyze(first) == analyze(second)
    for f in first["files"]:
        assert sha256_file(installed / name / f["path"]) == f["sha256"]


def test_actual_python_javascript_shell_syntax(installed):
    python = analyze(inventory(installed / "continuous-learning-v2"))
    js = analyze(inventory(installed / "council-multi-model"))
    assert any(f["rule"] == "python-execution" and f["node"] == "Call" for f in python["findings"])
    assert any(f["rule"] == "shell-command" and f["node"] == "command" for f in python["findings"])
    assert any(f["rule"] == "javascript-call" and f["node"] == "call_expression" for f in js["findings"])
    for f in python["findings"]:
        assert f["line"] >= 1 and f["column"] >= 1
    assert python["permissions"]["undeclared"]


def test_real_taint_traces(installed):
    result = analyze(inventory(installed / "continuous-learning-v2"))
    taints = [f for f in result["findings"] if f["rule"] == "tainted-sink"]
    assert taints
    assert all(f["trace"] and f["severity"] == "CRITICAL" for f in taints)


def test_real_secret_pattern_redaction(installed):
    bundle = inventory(installed / "security-review")
    result = analyze(bundle)
    assert result["findings"]
    for f in result["findings"]:
        if f["rule"] == "embedded-secret": assert "REDACTED" in f["snippet"]
    # Existing educational credentials are treated as evidence, never as verified active secrets.
    assert redact(bundle["bodies"]["SKILL.md"]) != bundle["bodies"]["SKILL.md"]


def test_archive_real_content_and_traversal(installed, tmp_path):
    source = installed / "terminal-ops/SKILL.md"
    good = tmp_path / "bundle.zip"
    with zipfile.ZipFile(good, "w") as z: z.write(source, "SKILL.md")
    assert inventory(good)["files"][0]["sha256"] == sha256_file(source)
    unsafe = tmp_path / "unsafe.zip"
    with zipfile.ZipFile(unsafe, "w") as z: z.write(source, "../SKILL.md")
    bundle = inventory(unsafe)
    assert not bundle["files"] and bundle["issues"][0]["rule"] == "path-escape"
    assert not (tmp_path.parent / "SKILL.md").exists()


def test_snapshot_install_and_quarantine(installed, tmp_path):
    store = Store(tmp_path / "db")
    report = scan(installed / "terminal-ops", store, rules_only=True)
    installed_copy = stage(report, store, tmp_path / "active", install=True)
    assert inventory(installed_copy["payload"])["sha256"] == report["digest"]
    risky = scan(installed / "security-review", store, rules_only=True)
    assert risky["verdict"] != "ALLOW"
    with pytest.raises(ValueError): stage(risky, store, tmp_path / "denied", install=True)
    held = stage(risky, store, tmp_path / "quarantine")
    assert Path(held["payload"]).exists() and (installed / "security-review").exists()
    assert store.verify()["entries"] == 4


def test_snapshot_change_is_rejected(installed, tmp_path):
    source = tmp_path / "source"
    shutil.copytree(installed / "terminal-ops", source)
    store = Store(tmp_path / "db")
    report = scan(source, store, rules_only=True)
    # Real version change: replace with a different existing skill's instructions.
    shutil.copy2(installed / "security-review/SKILL.md", source / "SKILL.md")
    with pytest.raises(ValueError, match="changed"): stage(report, store, tmp_path / "active", install=True)


def test_hash_chain_tamper_and_missing_record(installed, tmp_path):
    store = Store(tmp_path / "db")
    scan(installed / "terminal-ops", store, rules_only=True)
    assert store.verify()["valid"]
    original = store.audit.read_bytes()
    event = json.loads(original)
    event["payload"]["kind"] = "tampered"
    store.audit.write_text(json.dumps(event) + "\n", encoding="utf-8")
    with pytest.raises(ValueError): store.verify()
    store.audit.write_bytes(b"")
    with pytest.raises(ValueError): store.verify()


def test_waiver_scope_expiry_and_critical_precedence(installed, tmp_path):
    store = Store(tmp_path / "db")
    report = scan(installed / "continuous-learning-v2", store, rules_only=True)
    rule = next(f["rule"] for f in report["findings"] if f["severity"] == "CRITICAL")
    expiry = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
    waiver = store.waive(report["digest"], rule, expiry, "Local review of this exact installed skill version")
    assert store.active_waivers(report["digest"])[0]["id"] == waiver["id"]
    assert not store.active_waivers("0" * 64)
    again = scan(installed / "continuous-learning-v2", store, rules_only=True)
    assert again["verdict"] == "BLOCK"
    assert all(not f["waived"] for f in again["findings"] if f["severity"] == "CRITICAL")
    with store.connect() as c:
        c.execute("UPDATE waivers SET expires=?", ((datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat(),))
    with pytest.raises(ValueError, match="waiver"): store.active_waivers(report["digest"])


def test_real_version_comparison(installed, tmp_path):
    store = Store(tmp_path / "db")
    a = scan(installed / "terminal-ops", store, rules_only=True)
    b = scan(installed / "security-review", store, rules_only=True)
    assert compare(a, b)["changed"] == ["SKILL.md"]


def test_cli_exit_and_history(installed, tmp_path):
    cmd = [sys.executable, str(ROOT / "launch.py"), "--data", str(tmp_path / "db")]
    proc = subprocess.run([*cmd, "scan", str(installed / "security-review"), "--rules-only"], capture_output=True, timeout=30)
    assert proc.returncode in {2, 3}
    assert json.loads(proc.stdout)["verdict"] in {"QUARANTINE", "BLOCK"}
    history = subprocess.run([*cmd, "history"], capture_output=True, timeout=30)
    assert history.returncode == 0 and len(json.loads(history.stdout)) == 1


def test_dashboard_real_http_scan_and_csrf(installed, tmp_path):
    store = Store(tmp_path / "db")
    server = make_server(store, 0, [installed], rules_only=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_port}"
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(base + "/") as r:
            assert b"Trust starts" in r.read()
            assert "default-src 'self'" in r.headers["Content-Security-Policy"]
        with opener.open(base + "/api/state") as r: state = json.load(r)
        request = urllib.request.Request(base + "/api/scan", data=json.dumps({"path": str(installed / "terminal-ops")}).encode(), headers={"Content-Type": "application/json"})
        with pytest.raises(urllib.error.HTTPError) as error: opener.open(request)
        assert error.value.code == 403
        request.add_header("Origin", base)
        request.add_header("X-Scan-Token", state["token"])
        with opener.open(request) as r: assert r.status == 202
        import time
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            with opener.open(base + "/api/state") as r: state = json.load(r)
            if state["scans"]: break
            time.sleep(.05)
        assert state["metrics"]["scans"] == 1
        with opener.open(base + "/api/scan/" + state["scans"][0]["id"]) as r:
            assert json.load(r)["digest"] == inventory(installed / "terminal-ops")["sha256"]
    finally:
        server.shutdown()
        server.server_close()


def test_real_discovery(installed):
    paths = discover(installed)
    assert len(paths) == len(set(paths)) and str(installed / "terminal-ops") in paths


def test_unconfigured_ai_fails_closed(installed, tmp_path):
    report = scan(installed / "terminal-ops", Store(tmp_path / "db"))
    assert report["static_verdict"] == "ALLOW"
    assert report["verdict"] == "QUARANTINE" and report["ai"]["status"] == "unavailable"
