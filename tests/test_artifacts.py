"""Bind real PyPI wheel bytes to real computed artifact pins; no package execution."""

import hashlib
import json
import shutil
import zipfile
from pathlib import Path

import pytest

from skill_scanner.cli import main
from skill_scanner.engine import scan
from skill_scanner.inventory import inventory
from skill_scanner.store import Store


CORPUS = Path(__file__).parent / "corpus" / "packaging"
PROVENANCE = json.loads((CORPUS / "provenance.json").read_text(encoding="utf-8-sig"))
WHEEL = CORPUS / PROVENANCE["filename"]


@pytest.fixture
def project(tmp_path):
    target = tmp_path / "project"
    target.mkdir()
    shutil.copyfile(WHEEL, target / WHEEL.name)
    return target


def pin(project, algorithm="sha256", filename="requirements.txt"):
    digest = hashlib.new(algorithm, WHEEL.read_bytes()).hexdigest()
    (project / filename).write_text(f"packaging==25.0 --hash={algorithm}:{digest}\n", encoding="utf-8")


def assess(project, tmp_path, **options):
    return scan(project, Store(tmp_path / "db"), rules_only=True, **options)


@pytest.mark.parametrize("algorithm", ["sha256", "sha384", "sha512"])
def test_real_archive_bytes_match_requirement_pins(project, tmp_path, algorithm):
    pin(project, algorithm)
    report = assess(project, tmp_path, require_local_artifacts=True)
    verification = report["artifact_verification"]
    assert verification["required"] and verification["complete"]
    assert verification["bindings"][0]["status"] == "matched"
    assert verification["bindings"][0]["actual_sha256"] == PROVENANCE["sha256"]


def test_repacked_wheel_record_passes_but_external_pin_blocks(project, tmp_path):
    pin(project)
    with zipfile.ZipFile(WHEEL) as original, zipfile.ZipFile(project / WHEEL.name, "w", zipfile.ZIP_STORED) as changed:
        for member in original.infolist():
            if not member.is_dir():
                changed.writestr(member.filename, original.read(member))
    report = assess(project, tmp_path)
    assert report["wheel_integrity"][0]["record_status"] == "verified"
    assert report["artifact_verification"]["bindings"][0]["status"] == "mismatch"
    assert any(f["rule"] == "artifact-pin-mismatch" for f in report["findings"])
    assert report["verdict"] == "BLOCK" and not report["coverage"]["complete"]


def test_strict_missing_wheel_and_pin_fail_closed(project, tmp_path):
    pin(project)
    (project / WHEEL.name).unlink()
    report = assess(project, tmp_path, require_local_artifacts=True)
    assert any(f["rule"] == "artifact-required-missing" for f in report["findings"])
    (project / "requirements.txt").write_text("packaging==25.0\n")
    report = assess(project, tmp_path, require_local_artifacts=True)
    assert any(f["rule"] == "artifact-pin-required" for f in report["findings"])


def test_archive_hashes_are_separate_from_canonical_content_digest(tmp_path):
    original = inventory(WHEEL)
    assert original["container"]["sha256"] == PROVENANCE["sha256"]
    target = tmp_path / WHEEL.name
    with zipfile.ZipFile(WHEEL) as source, zipfile.ZipFile(target, "w", zipfile.ZIP_STORED) as archive:
        for member in source.infolist():
            if not member.is_dir():
                archive.writestr(member.filename, source.read(member))
    changed = inventory(target)
    assert changed["sha256"] == original["sha256"]
    assert changed["container"]["sha256"] != original["container"]["sha256"]


def test_nested_wheel_binds_inside_its_own_archive_context(project, tmp_path):
    pin(project)
    inner = tmp_path / "inner.zip"
    with zipfile.ZipFile(inner, "w") as archive:
        for path in project.iterdir():
            archive.write(path, path.name)
    outer = tmp_path / "outer.zip"
    with zipfile.ZipFile(outer, "w") as archive:
        archive.write(inner, "inner.zip")
    report = assess(outer, tmp_path, require_local_artifacts=True)
    assert report["artifact_verification"]["bindings"][0]["status"] == "matched"
    assert report["artifact_verification"]["bindings"][0]["artifact"].startswith("inner.zip!/")


def test_parallel_archive_context_does_not_supply_another_projects_wheel(project, tmp_path):
    pin(project)
    target = tmp_path / "outer.zip"
    inner = tmp_path / "vendor.zip"
    with zipfile.ZipFile(inner, "w") as archive:
        archive.write(WHEEL, WHEEL.name)
    with zipfile.ZipFile(target, "w") as archive:
        archive.write(project / "requirements.txt", "requirements.txt")
        archive.write(inner, "vendor.zip")
    report = assess(target, tmp_path, require_local_artifacts=True)
    assert any(f["rule"] == "artifact-required-missing" for f in report["findings"])


def test_operator_profile_and_cli_enforce_local_artifact_policy(project, tmp_path, capsys):
    pin(project)
    (project / WHEEL.name).unlink()
    profile = tmp_path / "profile.json"
    profile.write_text(json.dumps({"name": "Offline wheel pins", "version": 1, "require_local_artifacts": True}))
    report = assess(project, tmp_path, profile=profile)
    assert report["artifact_verification"]["required"] and report["verdict"] == "BLOCK"
    status = main(["--data", str(tmp_path / "cli-db"), "scan", str(project), "--rules-only", "--require-local-artifacts"])
    result = json.loads(capsys.readouterr().out)
    assert status == 3 and result["artifact_verification"]["required"]


def test_strict_empty_requirements_are_not_a_success(project, tmp_path):
    report = assess(project, tmp_path, require_local_artifacts=True)
    assert any(f["rule"] == "artifact-requirements-missing" for f in report["findings"])
    assert not report["artifact_verification"]["complete"]


def test_sibling_project_pins_do_not_cross_bind(project, tmp_path):
    (project / WHEEL.name).unlink()
    for name in ("first", "second"):
        folder = project / name
        folder.mkdir()
        if name == "first":
            shutil.copyfile(WHEEL, folder / WHEEL.name)
        else:
            with zipfile.ZipFile(WHEEL) as source, zipfile.ZipFile(folder / WHEEL.name, "w", zipfile.ZIP_STORED) as target:
                for member in source.infolist():
                    if not member.is_dir():
                        target.writestr(member.filename, source.read(member))
        digest = hashlib.sha256((folder / WHEEL.name).read_bytes()).hexdigest()
        (folder / "requirements.txt").write_text("packaging==25.0 --hash=sha256:" + digest + "\n")
    report = assess(project, tmp_path, require_local_artifacts=True)
    bindings = report["artifact_verification"]["bindings"]
    assert len(bindings) == 2 and all(row["status"] == "matched" for row in bindings)
    assert all(row["requirement"].split("/")[0] == row["artifact"].split("/")[0] for row in bindings)
