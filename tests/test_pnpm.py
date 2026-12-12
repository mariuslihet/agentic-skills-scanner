"""Pinned upstream pnpm files and explicitly mutated dependency-graph regressions."""

import copy
import hashlib
import json
import shutil
import zipfile
from pathlib import Path

import pytest
import yaml

from skill_scanner.advisories import import_advisory
from skill_scanner.dependencies import cyclone_dx, dependency_inventory
from skill_scanner.engine import scan
from skill_scanner.inventory import inventory
from skill_scanner.store import Store
from skill_scanner.yaml_data import parse_yaml_mapping


CORPUS = Path(__file__).parent / "corpus" / "pnpm"
ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def project(tmp_path):
    target = tmp_path / "project"
    target.mkdir()
    for filename in ("pnpm-lock.yaml", "package.json"):
        shutil.copyfile(CORPUS / filename, target / filename)
    return target


def load_lock(project):
    return parse_yaml_mapping((project / "pnpm-lock.yaml").read_text(encoding="utf-8"))[0]


def write_lock(project, document):
    (project / "pnpm-lock.yaml").write_text(yaml.safe_dump(document, sort_keys=False), encoding="utf-8")


def inspect(project):
    return dependency_inventory(inventory(project))


def rules(result):
    return {f["rule"] for f in result["findings"]}


def test_real_pnpm_inventory_sbom_and_advisory_pipeline(project, tmp_path):
    provenance = json.loads((CORPUS / "provenance.json").read_text(encoding="utf-8-sig"))
    for filename, digest in provenance["files"].items():
        assert hashlib.sha256((CORPUS / filename).read_bytes()).hexdigest() == digest
    document = load_lock(project)
    store = Store(tmp_path / "db")
    import_advisory(store, ROOT / "resources/advisories/GHSA-8q59-q68h-6hv4.json")
    report = scan(project, store, rules_only=True, advisories=True)
    result = report["dependencies"]
    pinned = [c for c in result["components"] if c["resolved"]]
    assert result["complete"] and len(pinned) == len(document["packages"]) == 560
    assert all(c["version"] and "(" not in c["version"] and c["integrity"] for c in pinned)
    assert "lock-format-unsupported" not in rules(result)
    package = next(c for c in pinned if c["name"] == "@antfu/ni")
    assert any(c["purl"] == package["purl"] for c in cyclone_dx(report)["components"])
    assert any(c["package"] == package["name"] and c["version"] == package["version"]
               for c in report["advisory_check"]["packages"])
    assert store.verify()["entries"] >= 2


@pytest.mark.parametrize("missing", ["snapshot", "package", "importer"])
def test_missing_resolutions_are_incomplete(project, missing):
    document = load_lock(project)
    dependency = document["importers"]["."]["devDependencies"]["@antfu/ni"]
    key = "@antfu/ni@" + dependency["version"]
    if missing == "snapshot":
        document["snapshots"].pop(key)
    elif missing == "package":
        document["packages"].pop(key)
    else:
        document["importers"].pop(".")
    write_lock(project, document)
    result = inspect(project)
    assert "lock-package-missing" in rules(result) and not result["complete"]


def test_supplied_manifest_drift_is_detected(project):
    manifest_path = project / "package.json"
    manifest = json.loads(manifest_path.read_text())
    manifest["devDependencies"]["@antfu/ni"] = manifest["devDependencies"]["@antfu/ni"].removeprefix("^")
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    assert "lock-manifest-drift" in rules(inspect(project))


@pytest.mark.parametrize("mutation", ["absent", "weak", "truncated"])
def test_invalid_artifact_hashes_are_detected(project, mutation):
    document = load_lock(project)
    resolution = next(iter(document["packages"].values()))["resolution"]
    if mutation == "absent":
        resolution.pop("integrity")
    elif mutation == "weak":
        resolution["integrity"] = resolution["integrity"].replace("sha512-", "sha1-")
    else:
        resolution["integrity"] = resolution["integrity"][:-5]
    write_lock(project, document)
    result = inspect(project)
    finding = next(f for f in result["findings"] if f["rule"] == "lock-integrity-missing")
    assert finding["line"] > 1


def test_importer_path_escape_blocks(project, tmp_path):
    document = load_lock(project)
    document["importers"]["../outside"] = document["importers"].pop(".")
    write_lock(project, document)
    report = scan(project, Store(tmp_path / "db"), rules_only=True)
    assert "pnpm-importer-path-escape" in {f["rule"] for f in report["findings"]}
    assert report["verdict"] == "BLOCK" and not report["coverage"]["complete"]


@pytest.mark.parametrize("suffix", ["\nlockfileVersion: '9.0'\n", "\nextra: &shared {}\nshared: *shared\n"])
def test_duplicate_keys_and_aliases_block_coverage(project, suffix):
    path = project / "pnpm-lock.yaml"
    path.write_text(path.read_text() + suffix, encoding="utf-8")
    result = inspect(project)
    assert "dependency-parse-error" in rules(result) and not result["complete"] and result["errors"]


def test_unsupported_schema_and_hook_configuration_stay_incomplete(project):
    document = load_lock(project)
    document["lockfileVersion"] = "13.0"
    write_lock(project, document)
    result = inspect(project)
    assert "lock-format-unsupported" in rules(result) and not result["complete"]
    document["lockfileVersion"] = "9.0"
    document["pnpmfileChecksum"] = hashlib.sha256((CORPUS / "package.json").read_bytes()).hexdigest()
    write_lock(project, document)
    result = inspect(project)
    assert "pnpm-feature-uninspected" in rules(result) and not result["complete"]


def test_boot_document_is_inspected_independently(project):
    document = load_lock(project)
    dependency = copy.deepcopy(document["importers"]["."]["devDependencies"]["pnpm"])
    key = "pnpm@" + dependency["version"]
    boot = {"lockfileVersion": "9.0", "importers": {".": {"packageManagerDependencies": {"pnpm": dependency}}},
            "packages": {key: copy.deepcopy(document["packages"][key])},
            "snapshots": {key: copy.deepcopy(document["snapshots"][key])}}
    path = project / "pnpm-lock.yaml"
    path.write_text(yaml.safe_dump_all([boot, document], sort_keys=False), encoding="utf-8")
    assert inspect(project)["complete"]
    boot["snapshots"].clear()
    path.write_text(yaml.safe_dump_all([boot, document], sort_keys=False), encoding="utf-8")
    result = inspect(project)
    assert "lock-package-missing" in rules(result) and not result["complete"]


def test_alias_and_nested_peer_resolution(project):
    document = load_lock(project)
    dependency = document["importers"]["."]["devDependencies"]["@antfu/ni"]
    dependency["version"] = "@antfu/ni@" + dependency["version"]
    write_lock(project, document)
    assert inspect(project)["complete"]


def test_nested_archive_importer_manifest_is_compared(project, tmp_path):
    target = tmp_path / "project.zip"
    with zipfile.ZipFile(target, "w") as archive:
        for path in project.iterdir():
            archive.write(path, "project/" + path.name)
    result = inspect(target)
    assert result["complete"] and "lock-manifest-drift" not in rules(result)
