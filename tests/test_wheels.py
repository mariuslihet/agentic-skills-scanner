"""Published PyPI wheel bytes and explicitly mutated integrity regressions."""

import base64
import csv
import hashlib
import io
import json
import zipfile
from pathlib import Path

import pytest

from skill_scanner.engine import scan
from skill_scanner.inventory import inventory
from skill_scanner.store import Store


CORPUS = Path(__file__).parent / "corpus" / "packaging"
PROVENANCE = json.loads((CORPUS / "provenance.json").read_text(encoding="utf-8-sig"))
WHEEL = CORPUS / PROVENANCE["filename"]


def wheel_members():
    with zipfile.ZipFile(WHEEL) as archive:
        return {member.filename: archive.read(member) for member in archive.infolist() if not member.is_dir()}


def write_wheel(tmp_path, members):
    target = tmp_path / WHEEL.name
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, body in members.items():
            archive.writestr(name, body)
    return target


def record_name(members):
    return next(name for name in members if name.endswith(".dist-info/RECORD"))


def rows(members):
    return list(csv.reader(io.StringIO(members[record_name(members)].decode())))


def replace_rows(members, entries):
    stream = io.StringIO(newline="")
    csv.writer(stream, lineterminator="\n").writerows(entries)
    members[record_name(members)] = stream.getvalue().encode()


def assess(target, tmp_path):
    return scan(target, Store(tmp_path / "db"), rules_only=True)


def test_published_wheel_has_matching_record_and_provenance(tmp_path):
    assert hashlib.sha256(WHEEL.read_bytes()).hexdigest() == PROVENANCE["sha256"]
    report = assess(WHEEL, tmp_path)
    wheel = report["wheel_integrity"][0]
    assert wheel["name"] == "packaging" and wheel["version"] == "25.0"
    assert wheel["record_status"] == "verified"
    assert wheel["checked_files"] == len(report["files"]) - 1
    assert not any(f["category"] == "wheel-integrity" or f["rule"] == "manifest-missing" for f in report["findings"])


def test_changed_package_bytes_block_even_with_an_allow_policy(tmp_path):
    members = wheel_members()
    member = next(name for name in members if name.endswith("/__init__.py"))
    members[member] += b"\n# Integrity regression: modified actual package content.\n"
    target = write_wheel(tmp_path, members)
    policy_path = tmp_path / "allow-policy.json"
    policy_path.write_text(json.dumps({level: "ALLOW" for level in ("LOW", "MEDIUM", "HIGH", "CRITICAL")}), encoding="utf-8")
    report = scan(target, Store(tmp_path / "db"), rules_only=True,
                  policy=policy_path)
    assert report["verdict"] == "BLOCK" and not report["coverage"]["complete"]
    assert any(f["rule"] == "wheel-record-mismatch" and f["path"] == member for f in report["findings"])


def test_deleted_and_unlisted_files_are_detected(tmp_path):
    members = wheel_members()
    removed = next(name for name in members if name.endswith("/__init__.py"))
    body = members.pop(removed)
    members["unlisted/" + removed] = body
    report = assess(write_wheel(tmp_path, members), tmp_path)
    assert {"wheel-record-missing-file", "wheel-record-unlisted"} <= {f["rule"] for f in report["findings"]}
    assert report["verdict"] == "BLOCK"


@pytest.mark.parametrize("mutation", ["duplicate", "escape", "weak", "size", "self-hash"])
def test_record_mutations_block(tmp_path, mutation):
    members = wheel_members()
    entries = rows(members)
    if mutation == "duplicate":
        entries.append(entries[0])
    elif mutation == "escape":
        entries[0][0] = "../" + entries[0][0]
    elif mutation == "weak":
        entries[0][1] = "sha1=" + entries[0][1].partition("=")[2]
    elif mutation == "size":
        entries[0][2] = str(int(entries[0][2]) + 1)
    else:
        entries[-1][1] = entries[0][1]
    replace_rows(members, entries)
    report = assess(write_wheel(tmp_path, members), tmp_path)
    assert report["verdict"] == "BLOCK" and report["wheel_integrity"][0]["record_status"] == "failed"


def test_missing_record_and_mismatched_metadata_block(tmp_path):
    members = wheel_members()
    members.pop(record_name(members))
    metadata = next(name for name in members if name.endswith(".dist-info/METADATA"))
    members[metadata] = members[metadata].replace(b"Version: 25.0", b"Version: 24.0", 1)
    report = assess(write_wheel(tmp_path, members), tmp_path)
    assert {"wheel-metadata-invalid", "wheel-record-invalid"} <= {f["rule"] for f in report["findings"]}


@pytest.mark.parametrize("mutation", ["tags", "version", "duplicate-name"])
def test_inconsistent_metadata_blocks(tmp_path, mutation):
    members = wheel_members()
    if mutation == "duplicate-name":
        member = next(name for name in members if name.endswith(".dist-info/METADATA"))
        members[member] = b"Name: packaging\n" + members[member]
    else:
        member = next(name for name in members if name.endswith(".dist-info/WHEEL"))
        original, changed = ((b"Tag: py3-none-any", b"Tag: py2-none-any") if mutation == "tags"
                             else (b"Wheel-Version: 1.0", b"Wheel-Version: 2.0"))
        assert original in members[member]
        members[member] = members[member].replace(original, changed, 1)
    report = assess(write_wheel(tmp_path, members), tmp_path)
    assert any(f["rule"] == "wheel-metadata-invalid" for f in report["findings"])
    assert report["verdict"] == "BLOCK"


def test_nested_wheel_and_renamed_archive_are_inspected(tmp_path):
    target = tmp_path / "bundle.zip"
    with zipfile.ZipFile(target, "w") as archive:
        archive.writestr("vendor/" + WHEEL.name, WHEEL.read_bytes())
    report = assess(target, tmp_path)
    assert report["wheel_integrity"][0]["record_status"] == "verified"
    assert report["wheel_integrity"][0]["path"] == "vendor/" + WHEEL.name
    renamed = tmp_path / "renamed.zip"
    renamed.write_bytes(WHEEL.read_bytes())
    assert assess(renamed, tmp_path)["wheel_integrity"][0]["record_status"] == "verified"


@pytest.mark.parametrize("algorithm", ["sha384", "sha512"])
def test_stronger_record_hashes_are_verified_against_real_bytes(tmp_path, algorithm):
    members = wheel_members()
    entries = rows(members)
    for row in entries:
        if row[1]:
            digest = hashlib.new(algorithm, members[row[0]]).digest()
            row[1] = algorithm + "=" + base64.urlsafe_b64encode(digest).decode().rstrip("=")
    replace_rows(members, entries)
    report = assess(write_wheel(tmp_path, members), tmp_path)
    assert report["wheel_integrity"][0]["record_status"] == "verified"
    first = inventory(WHEEL)["files"][0]
    assert len(first[algorithm]) == (96 if algorithm == "sha384" else 128)
