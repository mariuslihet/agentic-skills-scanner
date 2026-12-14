"""Pinned upstream Cargo lock and explicit source/checksum/reference mutations."""
import hashlib
import json
import shutil
from pathlib import Path

import pytest

from skill_scanner.cargo import inspect_cargo_builds
from skill_scanner.dependencies import dependency_inventory
from skill_scanner.inventory import inventory
from skill_scanner.advisories import import_advisory, query_advisories
from skill_scanner.cli import main
from skill_scanner.store import Store

CORPUS = Path(__file__).parent / "corpus/cargo"


@pytest.fixture
def project(tmp_path):
    shutil.copyfile(CORPUS / "Cargo.lock", tmp_path / "Cargo.lock")
    return tmp_path


def inspect(project):
    return dependency_inventory(inventory(project))


def test_real_cargo_lock_graph_and_provenance(project):
    proof = json.loads((CORPUS / "provenance.json").read_text(encoding="utf-8-sig"))
    for name, digest in proof["files"].items():
        assert hashlib.sha256((CORPUS / name).read_bytes()).hexdigest() == digest
    result = inspect(project)
    assert result["cargo"][0]["packages"] == 746
    assert result["cargo"][0]["complete"] and result["complete"]
    assert len(result["cargo"][0]["edges"]) > 1000
    assert any(c["ecosystem"] == "cargo" and c["integrity"] for c in result["components"])


@pytest.mark.parametrize("mutation", ["schema", "checksum", "reference", "source", "duplicate"])
def test_cargo_invalid_or_unresolved_inputs(project, mutation):
    path = project / "Cargo.lock"
    source = path.read_text()
    if mutation == "schema":
        source = source.replace("version = 4", "version = 99", 1)
    elif mutation == "checksum":
        source = source.replace('checksum = "', 'checksum = "x', 1)
    elif mutation == "reference":
        source = source.replace(' "cfg-if",', ' "cfg-if-missing-target",', 1)
    elif mutation == "source":
        source = source.replace("registry+https://", "unsupported+https://", 1)
    else:
        first = source.split("[[package]]", 2)[1]
        source += "\n[[package]]" + first
    path.write_text(source)
    result = inspect(project)
    assert not result["complete"] and not result["cargo"][0]["complete"]


def test_real_cargo_manifest_and_explicit_build_surfaces():
    source = (CORPUS / "Cargo.toml").read_text()
    findings = []
    def add(rule, *args, **kwargs):
        findings.append(rule)
    inspect_cargo_builds({"Cargo.toml": source}, add)
    assert not findings
    mutated = source + '\n[package]\nname = "uv"\nversion = "0.13.15"\nbuild = "compile.rs"\n[lib]\nproc-macro = true\n'
    inspect_cargo_builds({"Cargo.toml": mutated}, add)
    assert {"cargo-build-script", "cargo-build-missing", "cargo-procedural-macro"} <= set(findings)
    findings.clear()
    inspect_cargo_builds({"Cargo.toml": mutated.replace('"compile.rs"', '"../outside.rs"')}, add)
    assert "cargo-build-path-escape" in findings


def test_real_rustsec_advisory_matches_cargo_versions(tmp_path):
    corpus = CORPUS.parent / "rustsec"
    advisory = corpus / "RUSTSEC-2020-0071.json"
    proof = json.loads((corpus / "provenance.json").read_text(encoding="utf-8-sig"))
    assert hashlib.sha256(advisory.read_bytes()).hexdigest() == proof["sha256"]
    assert hashlib.sha256((corpus / "LICENSE").read_bytes()).hexdigest() == proof["license_sha256"]
    store = Store(tmp_path / "audit")
    import_advisory(store, advisory, proof["source"])
    vulnerable = query_advisories(store, "cargo", "time", "0.2.22")
    fixed = query_advisories(store, "cargo", "time", "0.2.23")
    assert vulnerable["ecosystem"] == "crates.io"
    assert vulnerable["records"][0]["affected"] is True
    assert fixed["records"][0]["affected"] is False


def test_rust_advisory_cli_accepts_cargo_ecosystem(tmp_path, capsys):
    data = tmp_path / "audit"
    store = Store(data)
    import_advisory(store, CORPUS.parent / "rustsec/RUSTSEC-2020-0071.json")
    status = main(["--data", str(data), "query-advisories", "--ecosystem", "cargo", "--package", "time", "--version", "0.2.22"])
    result = json.loads(capsys.readouterr().out)
    assert status == 0 and result["records"][0]["affected"] is True
