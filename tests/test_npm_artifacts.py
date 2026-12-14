"""Real registry tarball and real pnpm lock pins, with explicit byte mutations."""

import base64
import hashlib
import io
import json
import shutil
import tarfile
from pathlib import Path

import pytest

from skill_scanner.analysis import analyze
from skill_scanner.engine import scan
from skill_scanner.inventory import inventory
from skill_scanner.store import Store
from skill_scanner.npm_artifacts import inspect_npm_packages, verify_npm_artifacts
from skill_scanner.cli import main


CORPUS = Path(__file__).parent / "corpus"
ARTIFACT = CORPUS / "npm-tarball/remapping-2.3.0.tgz"
PROVENANCE = json.loads((ARTIFACT.parent / "provenance.json").read_text(encoding="utf-8-sig"))


@pytest.fixture
def project(tmp_path):
    target = tmp_path / "project"
    target.mkdir()
    for name in ("pnpm-lock.yaml", "package.json"):
        shutil.copyfile(CORPUS / "pnpm" / name, target / name)
    shutil.copyfile(ARTIFACT, target / ARTIFACT.name)
    return target


def repack(target, transform=lambda members: members):
    with tarfile.open(ARTIFACT) as archive:
        members = {member.name: archive.extractfile(member).read() for member in archive if member.isfile()}
    members = transform(members)
    with tarfile.open(target, "w:gz") as archive:
        for name, body in members.items():
            member = tarfile.TarInfo(name)
            member.size = len(body)
            archive.addfile(member, io.BytesIO(body))


def test_real_registry_bytes_metadata_and_lock_integrity_match(project):
    raw = ARTIFACT.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == PROVENANCE["sha256"]
    assert "sha512-" + base64.b64encode(hashlib.sha512(raw).digest()).decode() == PROVENANCE["integrity"]
    result = analyze(inventory(project))
    package = result["npm_packages"][0]
    assert package["metadata_valid"] and package["name"] == PROVENANCE["name"]
    assert package["hooks"] == ["prepublishOnly"]
    bindings = result["npm_artifact_verification"]["bindings"]
    assert len(bindings) == 1 and bindings[0]["status"] == "matched"
    assert any("npm-packed-metadata" in c["origins"] for c in result["dependencies"]["components"])


def test_actual_repacked_bytes_cannot_pass_original_sri(project, tmp_path):
    repack(project / ARTIFACT.name)
    report = scan(project, Store(tmp_path / "db"), rules_only=True)
    assert report["npm_packages"][0]["metadata_valid"]
    assert any(f["rule"] == "npm-artifact-pin-mismatch" for f in report["findings"])
    assert report["verdict"] == "BLOCK"


@pytest.mark.parametrize("mutation", ["identity", "duplicate", "missing-bin"])
def test_bad_packed_metadata_blocks(project, tmp_path, mutation):
    def transform(members):
        value = json.loads(members["package/package.json"])
        if mutation == "identity":
            value["version"] = 23
        elif mutation == "missing-bin":
            value["bin"] = {"remapping": "../../outside.js"}
        body = json.dumps(value).encode()
        if mutation == "duplicate":
            body = b'{"name":"@ampproject/remapping",' + body[1:]
        members["package/package.json"] = body
        return members
    repack(project / ARTIFACT.name, transform)
    report = scan(project, Store(tmp_path / "db"), rules_only=True)
    rules = {f["rule"] for f in report["findings"]}
    assert rules & {"npm-packed-metadata-invalid", "npm-packed-entrypoint-missing"}
    assert report["verdict"] == "BLOCK" and not report["coverage"]["complete"]


def test_strict_cli_policy_requires_all_locked_tarballs(project, tmp_path):
    report = scan(project, Store(tmp_path / "db"), rules_only=True, require_npm_artifacts=True)
    assert report["npm_artifact_verification"]["required"]
    assert any(row["status"] == "matched" for row in report["npm_artifact_verification"]["bindings"])
    assert any(f["rule"] == "npm-artifact-required-missing" for f in report["findings"])
    assert report["verdict"] == "BLOCK"


def test_packed_bin_and_native_build_surfaces_are_detected(tmp_path):
    target = tmp_path / ARTIFACT.name
    def transform(members):
        value = json.loads(members["package/package.json"])
        script = next(name for name in members if name.endswith(".js"))
        value["bin"] = {"remapping": script.removeprefix("package/")}
        members["package/binding.gyp"] = b"{}\n"
        members["package/package.json"] = json.dumps(value).encode()
        return members
    repack(target, transform)
    report = analyze(inventory(target))
    assert {"npm-packed-native-build", "npm-packed-command"} <= {f["rule"] for f in report["findings"]}


def test_sibling_lock_directories_cannot_bind_each_others_artifacts(project):
    sibling = project / "other"
    sibling.mkdir()
    shutil.copyfile(project / "pnpm-lock.yaml", sibling / "pnpm-lock.yaml")
    artifact = sibling / ARTIFACT.name
    shutil.move(project / ARTIFACT.name, artifact)
    result = analyze(inventory(project), require_npm_artifacts=True)
    rows = [r for r in result["npm_artifact_verification"]["bindings"] if r["name"] == "@ampproject/remapping"]
    assert any(r["lock"] == "pnpm-lock.yaml" and r["status"] == "missing" for r in rows)
    assert any(r["lock"].startswith("other/") and r["status"] == "matched" for r in rows)


def test_stronger_sri_mismatch_cannot_be_hidden_by_weaker_match(tmp_path):
    bundle = inventory(ARTIFACT)
    packages = inspect_npm_packages(bundle, lambda *args, **kwargs: None)
    data = ARTIFACT.read_bytes()
    weak = "sha256-" + base64.b64encode(hashlib.sha256(data).digest()).decode()
    changed = "sha512-" + base64.b64encode(hashlib.sha512(data + b"\n").digest()).decode()
    dependencies = {"npm_artifact_pins": [{"name": packages[0]["name"], "version": packages[0]["version"],
                     "sources": ["package-lock.json"], "integrity": [weak + " " + changed]}]}
    result = verify_npm_artifacts(bundle, packages, dependencies, lambda *args, **kwargs: None)
    assert result["bindings"][0]["status"] == "mismatch"


def test_npm_artifact_requirement_reaches_profile_and_cli(project, tmp_path, capsys):
    profile = tmp_path / "npm-policy.json"
    profile.write_text(json.dumps({"version": 1, "name": "Actual npm artifact boundary", "require_npm_artifacts": True}))
    report = scan(project, Store(tmp_path / "profile-db"), rules_only=True, profile=profile)
    assert report["npm_artifact_verification"]["required"] and report["verdict"] == "BLOCK"
    status = main(["--data", str(tmp_path / "cli-db"), "scan", str(project), "--rules-only", "--require-npm-artifacts"])
    result = json.loads(capsys.readouterr().out)
    assert status == 3 and result["npm_artifact_verification"]["required"]
