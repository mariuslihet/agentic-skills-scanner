"""A real upstream LFS pointer, without downloading or executing its payload."""
import hashlib
import json
import shutil
from pathlib import Path

import pytest

from skill_scanner.engine import scan
from skill_scanner.git_lfs import inspect_lfs
from skill_scanner.store import Store

CORPUS = Path(__file__).parent / "corpus/git-lfs"


def inspect(body, configuration=None):
    findings = []
    bodies = {"model.pointer": body}
    if configuration:
        bodies[".lfsconfig"] = configuration
    result = inspect_lfs(bodies, lambda rule, *a, **k: findings.append(rule))
    return result, findings


def test_real_pointer_oid_size_provenance_and_uninspected_payload():
    proof = json.loads((CORPUS / "provenance.json").read_text(encoding="utf-8-sig"))
    assert hashlib.sha256((CORPUS / "model.pointer").read_bytes()).hexdigest() == proof["sha256"]
    assert hashlib.sha256((CORPUS / "LICENSE").read_bytes()).hexdigest() == proof["license_sha256"]
    assert proof["payload_downloaded"] is False
    result, findings = inspect((CORPUS / "model.pointer").read_text(encoding="utf-8"))
    pointer = result["pointers"][0]
    assert pointer["pointer_valid"] and pointer["size"] == 440473133
    assert not pointer["payload_inspected"] and "lfs-content-unavailable" in findings


@pytest.mark.parametrize("mutation", ["oid", "size", "duplicate", "version", "newline", "order"])
def test_malformed_pointer_does_not_pass_as_inspected_content(mutation):
    body = (CORPUS / "model.pointer").read_text(encoding="utf-8")
    if mutation == "oid":
        body = body.replace("sha256:", "sha512:")
    elif mutation == "size":
        body = body.replace("size 440473133", "size -1")
    elif mutation == "duplicate":
        body += "size 440473133\n"
    elif mutation == "version":
        body = body.replace("/spec/v1", "/spec/v99")
    elif mutation == "newline":
        body = body.rstrip("\n")
    else:
        lines = body.splitlines()
        body = "\n".join([lines[0], lines[2], lines[1]]) + "\n"
    result, findings = inspect(body)
    assert not result["pointers"][0]["pointer_valid"] and "lfs-pointer-invalid" in findings


def test_documentation_mention_is_not_treated_as_a_pointer():
    body = "This is a documentation example:\n\n" + (CORPUS / "model.pointer").read_text(encoding="utf-8")
    assert inspect(body) == ({"pointers": [], "configurations": []}, [])


def test_lfs_endpoint_override_and_uninspected_includes_are_reported():
    result, findings = inspect("ordinary source", '[lfs]\nurl = http://127.0.0.1/objects\n[include]\npath = ../external\n')
    assert not result["configurations"][0]["valid"]
    assert {"lfs-endpoint-override", "lfs-cleartext-endpoint", "lfs-config-uninspected"} <= set(findings)


def test_pointer_payload_gap_is_not_waivable(tmp_path):
    project = tmp_path / "bundle"
    project.mkdir()
    shutil.copyfile(CORPUS / "model.pointer", project / "model.pointer")
    store = Store(tmp_path / "audit")
    first = scan(project, store, rules_only=True)
    store.waive(first["digest"], "lfs-content-unavailable", "2027-01-01T00:00:00+00:00", "Verify LFS payload coverage cannot be waived")
    second = scan(project, store, rules_only=True)
    assert any(f["rule"] == "lfs-content-unavailable" and not f["waived"] for f in second["findings"])
    assert second["verdict"] == "BLOCK" and not second["coverage"]["complete"]
