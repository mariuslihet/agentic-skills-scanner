"""Published wheel package metadata and plugin/command declarations."""

import base64
import csv
import hashlib
import io
import json
import zipfile
from pathlib import Path

import pytest

from skill_scanner.dependencies import cyclone_dx
from skill_scanner.engine import scan
from skill_scanner.store import Store


CORPUS = Path(__file__).parent / "corpus" / "wheel-cli"
PROVENANCE = json.loads((CORPUS / "provenance.json").read_text(encoding="utf-8-sig"))
WHEEL = CORPUS / PROVENANCE["filename"]


def assess(target, tmp_path):
    return scan(target, Store(tmp_path / "db"), rules_only=True)


def mutate(tmp_path, filename_suffix, transform):
    with zipfile.ZipFile(WHEEL) as archive:
        members = {n: archive.read(n) for n in archive.namelist() if not n.endswith("/")}
    member = next(name for name in members if name.endswith(filename_suffix))
    members[member] = transform(members[member])
    record = next(name for name in members if name.endswith(".dist-info/RECORD"))
    rows = list(csv.reader(io.StringIO(members[record].decode())))
    for row in rows:
        if row[0] == member:
            row[1] = "sha256=" + base64.urlsafe_b64encode(hashlib.sha256(members[member]).digest()).decode().rstrip("=")
            row[2] = str(len(members[member]))
    stream = io.StringIO(newline="")
    csv.writer(stream, lineterminator="\n").writerows(rows)
    members[record] = stream.getvalue().encode()
    target = tmp_path / WHEEL.name
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, body in members.items():
            archive.writestr(name, body)
    return target


def test_real_distribution_identity_optional_requirements_and_entrypoints(tmp_path):
    assert hashlib.sha256(WHEEL.read_bytes()).hexdigest() == PROVENANCE["sha256"]
    report = assess(WHEEL, tmp_path)
    wheel = report["wheel_integrity"][0]
    assert wheel["record_status"] == "verified" and wheel["requires_python"] == ">=3.8"
    assert any(e["name"] == "wheel" and e["module"] == "wheel.cli" for e in wheel["entrypoints"])
    assert any(e["group"] == "distutils.commands" for e in wheel["entrypoints"])
    components = report["dependencies"]["components"]
    package = next(c for c in components if c["name"] == "wheel")
    assert package["version"] == "0.45.1" and package["origins"] == ["wheel-metadata"]
    assert not package["resolved"]
    pytest_requirement = next(c for c in components if c["name"] == "pytest")
    assert any('extra == "test"' in constraint for constraint in pytest_requirement["constraints"])
    assert any(c["name"] == "wheel" and c["version"] == "0.45.1" for c in cyclone_dx(report)["components"])
    assert {"wheel-command-entrypoint", "wheel-plugin-entrypoint"} <= {f["rule"] for f in report["findings"]}


@pytest.mark.parametrize("mutation", ["target", "duplicate", "defaults"])
def test_malformed_entrypoint_metadata_blocks_even_with_consistent_record(tmp_path, mutation):
    def transform(body):
        if mutation == "target":
            return body.replace(b"wheel=wheel.cli:main", b"wheel=wheel.cli:main;exit")
        if mutation == "duplicate":
            return body.replace(b"wheel=wheel.cli:main", b"wheel=wheel.cli:main\nwheel=wheel.cli:main")
        return b"[DEFAULT]\nwheel=wheel.cli:main\n" + body
    target = mutate(tmp_path, "/entry_points.txt", transform)
    report = assess(target, tmp_path)
    assert any(f["rule"] == "wheel-entrypoint-invalid" for f in report["findings"])
    assert not any(f["rule"] == "wheel-record-mismatch" for f in report["findings"])
    assert report["verdict"] == "BLOCK" and not report["coverage"]["complete"]


@pytest.mark.parametrize("field", ["Requires-Dist", "Requires-Python"])
def test_malformed_dependency_or_interpreter_metadata_blocks(tmp_path, field):
    target = mutate(tmp_path, "/METADATA", lambda body: (field + ": not a valid requirement !!!\n").encode() + body)
    report = assess(target, tmp_path)
    assert any(f["rule"] == "wheel-metadata-invalid" for f in report["findings"])
    assert not any(f["rule"] == "wheel-record-mismatch" for f in report["findings"])
