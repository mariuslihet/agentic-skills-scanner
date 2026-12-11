"""Actual cryptographic operations and pinned, published advisory records."""
import json
import os
import secrets
import shutil
import subprocess
import sys
import time
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from skill_scanner.advisories import import_advisory, query_advisories, advisory_snapshot
from skill_scanner.engine import scan, stage
from skill_scanner.inventory import sha256_file
from skill_scanner.signatures import generate_keys, sign_bundle, verify_bundle
from skill_scanner.store import Store
from skill_scanner.trust import approve, verify_load

ROOT = Path(__file__).resolve().parents[1]
ADVISORY = ROOT / "resources/advisories/GHSA-8q59-q68h-6hv4.json"
SECOND = ROOT / "resources/advisories/GHSA-6757-jp84-gxfx.json"


@pytest.fixture
def signing_keys(tmp_path):
    password = secrets.token_urlsafe(32).encode()
    private, public = tmp_path / "private.pem", tmp_path / "public.pem"
    metadata = generate_keys(private, public, password)
    assert private.read_bytes().startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----")
    return private, public, password, metadata["key_id"]


def future(): return (datetime.now(timezone.utc) + timedelta(days=1)).isoformat()


def test_real_signature_content_and_trusted_key(installed, tmp_path, signing_keys):
    private, public, password, pin = signing_keys
    target = tmp_path / "skill"
    shutil.copytree(installed / "terminal-ops", target)
    signature = tmp_path / "bundle.sig.json"
    signed = sign_bundle(target, private, password, future(), signature)
    assert verify_bundle(target, signature, public, pin)["sha256"] == signed["sha256"]
    other_private, other_public = tmp_path / "other-private.pem", tmp_path / "other-public.pem"
    generate_keys(other_private, other_public, password)
    with pytest.raises(ValueError, match="trusted fingerprint"): verify_bundle(target, signature, other_public, pin)
    shutil.copy2(installed / "security-review/SKILL.md", target / "SKILL.md")
    with pytest.raises(ValueError, match="inspected content"): verify_bundle(target, signature, public, pin)


def test_signature_tamper_and_wrong_password(installed, tmp_path, signing_keys):
    private, public, password, pin = signing_keys
    signature = tmp_path / "bundle.sig.json"
    with pytest.raises(ValueError): sign_bundle(installed / "terminal-ops", private, secrets.token_bytes(32), future(), signature)
    sign_bundle(installed / "terminal-ops", private, password, future(), signature)
    record = json.loads(signature.read_text())
    record["payload"]["sha256"] = sha256_file(installed / "terminal-ops/SKILL.md")
    signature.write_text(json.dumps(record))
    with pytest.raises(ValueError, match="verification failed"): verify_bundle(installed / "terminal-ops", signature, public, pin)


def test_real_signature_expiry(installed, tmp_path, signing_keys):
    private, public, password, pin = signing_keys
    signature = tmp_path / "expiring.sig.json"
    expiry = datetime.now(timezone.utc) + timedelta(seconds=1)
    sign_bundle(installed / "terminal-ops", private, password, expiry.isoformat(), signature)
    time.sleep(max(0, (expiry - datetime.now(timezone.utc)).total_seconds()) + .03)
    with pytest.raises(ValueError, match="expired"): verify_bundle(installed / "terminal-ops", signature, public, pin)


def test_signatures_cannot_override_static_blocks(installed, tmp_path, signing_keys):
    private, public, password, pin = signing_keys
    signature = tmp_path / "review.sig.json"
    sign_bundle(installed / "security-review", private, password, future(), signature)
    report = scan(installed / "security-review", Store(tmp_path / "db"), rules_only=True, signature=signature, public_key=public, key_pin=pin)
    assert report["signature"]["status"] == "verified"
    assert report["verdict"] == "BLOCK"


def test_mandatory_signature_profile(installed, tmp_path, signing_keys):
    private, public, password, pin = signing_keys
    profile = tmp_path / "profile.json"
    profile.write_text(json.dumps({"version": 1, "name": "Pinned local signer", "require_signature": True, "trusted_signers": [pin]}))
    store = Store(tmp_path / "db")
    absent = scan(installed / "terminal-ops", store, rules_only=True, profile=profile)
    assert absent["verdict"] == "BLOCK"
    signature = tmp_path / "clean.sig.json"
    sign_bundle(installed / "terminal-ops", private, password, future(), signature)
    valid = scan(installed / "terminal-ops", store, rules_only=True, profile=profile, signature=signature, public_key=public, key_pin=pin)
    assert valid["verdict"] == "ALLOW"


def test_signature_outputs_cannot_enter_signed_bundle(installed, tmp_path, signing_keys):
    private, _, password, _ = signing_keys
    target = tmp_path / "skill"
    shutil.copytree(installed / "terminal-ops", target)
    with pytest.raises(ValueError, match="outside"):
        sign_bundle(target, private, password, future(), target / "signature.json")


def test_unsafe_omitted_members_cannot_be_signed(installed, tmp_path, signing_keys):
    private, _, password, _ = signing_keys
    archive = tmp_path / "unsafe.zip"
    with zipfile.ZipFile(archive, "w") as z:
        z.write(installed / "terminal-ops/SKILL.md", "SKILL.md")
        z.write(installed / "terminal-ops/SKILL.md", "../SKILL.md")
    with pytest.raises(ValueError, match="incomplete or unsafe"):
        sign_bundle(archive, private, password, future(), tmp_path / "unsafe.sig.json")


def test_actual_advisory_record_and_affected_boundary(tmp_path):
    assert sha256_file(ADVISORY) == "b94edfff8b34d862582c3954f48698d0da9b209f168bab953a12c9ca3f69b20a"
    store = Store(tmp_path / "db")
    result = import_advisory(store, ADVISORY, "https://github.com/advisories/GHSA-8q59-q68h-6hv4")
    assert result["added"]
    assert query_advisories(store, "pypi", "PyYAML", "5.3.1")["records"][0]["affected"] is True
    assert query_advisories(store, "pypi", "PyYAML", "5.4")["records"][0]["affected"] is False
    assert not import_advisory(store, ADVISORY)["added"]
    assert store.verify()["entries"] == 1


def test_local_advisory_scan_uses_real_pinned_dependency_versions(tmp_path):
    target = tmp_path / "project"
    target.mkdir()
    shutil.copy2(ROOT / "pyproject.toml", target / "pyproject.toml")
    store = Store(tmp_path / "db")
    import_advisory(store, ADVISORY)
    report = scan(target, store, rules_only=True, advisories=True)
    checks = [p for p in report["advisory_check"]["packages"] if p["package"] == "pyyaml"]
    assert checks and checks[0]["version"] == "6.0.4"
    assert checks[0]["records"][0]["affected"] is False
    assert not any(f["rule"] == "known-vulnerable-dependency" for f in report["findings"])


def test_requested_advisories_fail_closed_when_empty(installed, tmp_path):
    report = scan(installed / "terminal-ops", Store(tmp_path / "db"), rules_only=True, advisories=True)
    assert report["verdict"] == "BLOCK"
    assert any(f["rule"] == "advisory-data-missing" for f in report["findings"])


def test_advisory_database_tampering_is_detected(tmp_path):
    store = Store(tmp_path / "db")
    import_advisory(store, ADVISORY)
    with store.connect() as c: c.execute("UPDATE advisories SET record='{}'")
    with pytest.raises(ValueError, match="advisory"): store.verify()


def test_advisory_updates_invalidate_associated_approval(installed, tmp_path):
    store = Store(tmp_path / "db")
    import_advisory(store, ADVISORY)
    report = scan(installed / "terminal-ops", store, rules_only=True, advisories=True)
    approval = approve(store, report["id"], future(), "Reviewed this exact bundle against the current local advisory snapshot")
    previous = advisory_snapshot(store)
    import_advisory(store, SECOND)
    assert advisory_snapshot(store) != previous
    assert any("Advisory database changed" in r for r in verify_load(store, installed / "terminal-ops", approval["id"])["reasons"])
    with pytest.raises(ValueError, match="advisory data changed"): stage(report, store, tmp_path / "active", install=True)


def test_expired_signature_cannot_be_installed_after_scan(installed, tmp_path, signing_keys):
    private, public, password, pin = signing_keys
    signature = tmp_path / "expiring.sig.json"
    expiry = datetime.now(timezone.utc) + timedelta(seconds=2)
    sign_bundle(installed / "terminal-ops", private, password, expiry.isoformat(), signature)
    store = Store(tmp_path / "db")
    report = scan(installed / "terminal-ops", store, rules_only=True, signature=signature, public_key=public, key_pin=pin)
    assert report["verdict"] == "ALLOW"
    time.sleep(max(0, (expiry - datetime.now(timezone.utc)).total_seconds()) + .03)
    with pytest.raises(ValueError, match="signature expired"): stage(report, store, tmp_path / "active", install=True)


def test_cli_encrypted_keys_sign_verify_and_advisory_query(installed, tmp_path):
    password = secrets.token_urlsafe(32)
    env = {**os.environ, "SCANNER_TEST_KEY_PASSWORD": password}
    cmd = [sys.executable, str(ROOT / "launch.py"), "--data", str(tmp_path / "db")]
    private, public, signature = tmp_path / "private.pem", tmp_path / "public.pem", tmp_path / "bundle.sig.json"
    keygen = subprocess.run([*cmd, "keygen", "--private-key", str(private), "--public-key", str(public), "--password-env", "SCANNER_TEST_KEY_PASSWORD"], env=env, capture_output=True, timeout=30)
    assert keygen.returncode == 0, keygen.stderr
    pin = json.loads(keygen.stdout)["key_id"]
    signed = subprocess.run([*cmd, "sign-bundle", str(installed / "terminal-ops"), "--private-key", str(private), "--password-env", "SCANNER_TEST_KEY_PASSWORD", "--expires", future(), "--output", str(signature)], env=env, capture_output=True, timeout=30)
    assert signed.returncode == 0, signed.stderr
    verified = subprocess.run([*cmd, "verify-signature", str(installed / "terminal-ops"), "--signature", str(signature), "--public-key", str(public), "--key-pin", pin], capture_output=True, timeout=30)
    assert verified.returncode == 0, verified.stderr
    assert password not in keygen.stdout.decode() + signed.stdout.decode()
    imported = subprocess.run([*cmd, "import-advisory", str(ADVISORY)], capture_output=True, timeout=30)
    assert imported.returncode == 0, imported.stderr
    queried = subprocess.run([*cmd, "query-advisories", "--ecosystem", "pypi", "--package", "PyYAML", "--version", "5.4"], capture_output=True, timeout=30)
    assert queried.returncode == 0 and json.loads(queried.stdout)["records"][0]["affected"] is False
