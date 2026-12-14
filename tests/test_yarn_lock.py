"""Real modern Yarn lockfile, selected real subgraphs, and explicit mutations."""

import hashlib
import json
import shutil
from pathlib import Path

import pytest
import yaml

from skill_scanner.dependencies import dependency_inventory
from skill_scanner.inventory import inventory
from skill_scanner.yaml_data import parse_yaml_mapping


CORPUS = Path(__file__).parent / "corpus/yarn"


@pytest.fixture
def project(tmp_path):
    target = tmp_path / "project"
    target.mkdir()
    for name in ("yarn.lock", "package.json"):
        shutil.copyfile(CORPUS / name, target / name)
    return target


def load(project):
    return parse_yaml_mapping((project / "yarn.lock").read_text(), max_nodes=80000)[0]


def inspect(project):
    return dependency_inventory(inventory(project))


def test_real_yarn_registry_workspace_graph_and_cache_hashes(project):
    provenance = json.loads((CORPUS / "provenance.json").read_text(encoding="utf-8-sig"))
    for name, digest in provenance["files"].items():
        assert hashlib.sha256((CORPUS / name).read_bytes()).hexdigest() == digest
    result = inspect(project)
    lock = result["yarn"][0]
    assert len(lock["entries"]) == 1551 and len(lock["edges"]) == 3104
    assert lock["cache_checksums"] == 1500
    assert not lock["complete"]  # Upstream references patch material outside the retained input.
    assert any(f["rule"] == "yarn-source-unresolved" for f in result["findings"])
    assert not any(f["rule"] == "lock-format-unsupported" for f in result["findings"])
    assert any("yarn-workspace" in c["origins"] and c["name"] == "yup" for c in result["components"])
    assert result["npm_artifact_pins"] == []  # Cache ZIP hashes must never become npm tarball SRI pins.


def real_leaf(project):
    document = load(project)
    key = next(key for key, value in document.items() if key != "__metadata" and "@npm:" in value["resolution"]
               and not value.get("dependencies") and not value.get("optionalDependencies") and value.get("checksum"))
    return {"__metadata": document["__metadata"], key: document[key]}, key


def test_real_registry_leaf_is_complete_without_invented_entries(project):
    document, key = real_leaf(project)
    (project / "package.json").unlink()
    (project / "yarn.lock").write_text(yaml.safe_dump(document, sort_keys=False))
    result = inspect(project)
    assert result["complete"] and len(result["yarn"][0]["entries"]) == 1
    assert result["components"][0]["version"] == document[key]["version"]


def test_nested_workspace_cannot_replace_root_manifest_for_drift_checks(project):
    document = load(project)
    key = next(key for key, entry in document.items() if key != "__metadata" and entry.get("resolution", "").startswith("yup@workspace:"))
    entry = dict(document[key])
    entry["resolution"] = "yup@workspace:child"
    entry.pop("dependencies", None)
    entry.pop("optionalDependencies", None)
    (project / "yarn.lock").write_text(yaml.safe_dump({"__metadata": document["__metadata"], key: entry}))
    child = project / "child"
    child.mkdir()
    actual = json.loads((project / "package.json").read_text())
    for section in ("dependencies", "devDependencies", "optionalDependencies", "resolutions"):
        actual.pop(section, None)
    (child / "package.json").write_text(json.dumps(actual))
    result = inspect(project)
    assert any(f["rule"] == "yarn-reference-missing" for f in result["findings"])


@pytest.mark.parametrize("mutation", ["schema", "checksum", "identity", "missing-edge", "duplicate", "alias"])
def test_yarn_ambiguous_or_malformed_data_stays_incomplete(project, mutation):
    document, key = real_leaf(project)
    (project / "package.json").unlink()
    if mutation == "schema":
        document["__metadata"]["version"] = "99"
    elif mutation == "checksum":
        document[key]["checksum"] += "invalid"
    elif mutation == "identity":
        document[key]["version"] = "not-a-version"
    elif mutation == "missing-edge":
        document[key]["dependencies"] = {"absent-from-this-lock": "npm:1.0.0"}
    text = yaml.safe_dump(document, sort_keys=False)
    if mutation == "duplicate":
        text += "\n__metadata: {}\n"
    elif mutation == "alias":
        text += "\nextra: &shared {}\nshared: *shared\n"
    (project / "yarn.lock").write_text(text)
    result = inspect(project)
    assert not result["complete"]
    assert {f["rule"] for f in result["findings"]} & {"lock-format-unsupported", "yarn-lock-invalid", "yarn-reference-missing"}


def test_manifest_dependency_cannot_hide_behind_unrelated_override(project):
    document, key = real_leaf(project)
    (project / "yarn.lock").write_text(yaml.safe_dump(document, sort_keys=False))
    result = inspect(project)
    assert any(f["rule"] == "yarn-reference-missing" for f in result["findings"])
