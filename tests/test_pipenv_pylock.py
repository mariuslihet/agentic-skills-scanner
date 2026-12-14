"""Actual Pipenv manifest/locks and real local wheel bytes; mutated negative cases."""

import hashlib
import json
import shutil
from pathlib import Path

import pytest

from skill_scanner.dependencies import dependency_inventory, cyclone_dx
from skill_scanner.engine import scan
from skill_scanner.inventory import inventory
from skill_scanner.store import Store


CORPUS = Path(__file__).parent / "corpus"


@pytest.fixture
def project(tmp_path):
    target = tmp_path / "project"
    target.mkdir()
    for name in ("Pipfile", "Pipfile.lock", "pylock.toml"):
        shutil.copyfile(CORPUS / "pipenv" / name, target / name)
    return target


def inspect(project):
    return dependency_inventory(inventory(project))


def test_real_manifest_canonical_hash_and_both_locks(project, tmp_path):
    provenance = json.loads((CORPUS / "pipenv/provenance.json").read_text(encoding="utf-8-sig"))
    for name, digest in provenance["files"].items():
        assert hashlib.sha256((CORPUS / "pipenv" / name).read_bytes()).hexdigest() == digest
    report = scan(project, Store(tmp_path / "db"), rules_only=True)
    result = report["dependencies"]
    assert result["complete"]
    assert result["pipenv"][0]["hash_matches"] and result["pipenv"][0]["locked_packages"] == 91
    assert result["pylocks"][0]["complete"] and len(result["pylocks"][0]["packages"]) == 85
    assert result["pylocks"][0]["artifact_count"] == 836
    assert any("pylock" in component["origins"] for component in result["components"])
    assert any(c["name"] == "filelock" for c in cyclone_dx(report)["components"])
    assert "manifest-missing" not in {f["rule"] for f in report["findings"]}


@pytest.mark.parametrize("mutation", ["manifest", "lock-hash", "version", "duplicate", "runtime-missing"])
def test_pipenv_stale_or_ambiguous_metadata_is_incomplete(project, mutation):
    path = project / "Pipfile.lock"
    lock = json.loads(path.read_text())
    if mutation == "manifest":
        manifest = project / "Pipfile"
        manifest.write_text(manifest.read_text().replace('filelock = ">=4.2.1"', 'filelock = "<4.2.1"'))
    elif mutation == "runtime-missing":
        (project / "pylock.toml").unlink()
    elif mutation == "duplicate":
        path.write_text('{"_meta":{},' + path.read_text()[1:])
    else:
        if mutation == "lock-hash":
            lock["_meta"]["hash"]["sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
        else:
            next(iter(lock["default"].values()))["version"] = ">=0"
        path.write_text(json.dumps(lock))
    result = inspect(project)
    assert not result["complete"]
    assert any(f["rule"] in {"pipenv-lock-drift", "pipenv-lock-invalid", "pipenv-runtime-lock-uninspected"} for f in result["findings"])


def test_pipenv_tls_source_policy_and_task_commands(project):
    path = project / "Pipfile"
    path.write_text(path.read_text().replace("verify_ssl = true", "verify_ssl = false").replace("https://pypi.org/simple", "http://pypi.org/simple"))
    result = inspect(project)
    assert {"pipenv-tls-verification-disabled", "pipenv-cleartext-source", "pipenv-script"} <= {f["rule"] for f in result["findings"]}


@pytest.mark.parametrize("mutation", ["schema", "hash", "source", "reference"])
def test_pylock_invalid_structures_are_explicit(project, mutation):
    path = project / "pylock.toml"
    source = path.read_text()
    if mutation == "schema":
        source = source.replace('lock-version = "1.0"', 'lock-version = "2.0"')
    elif mutation == "hash":
        source = source.replace('hashes = {sha256 = "', 'hashes = {sha256 = "x', 1)
    elif mutation == "source":
        source = source.replace('name = "distlib"', 'vcs = {type = "git", url = "https://github.com/pypa/distlib"}\nname = "distlib"', 1)
    else:
        source += '\n[[packages.dependencies]]\nname = "package-absent-from-this-lock"\n'
    path.write_text(source)
    result = inspect(project)
    assert not result["complete"] and not result["pylocks"][0]["complete"]


def test_local_pylock_hashes_bind_actual_wheel_bytes(tmp_path):
    project = tmp_path / "local"
    project.mkdir()
    wheel = CORPUS / "packaging/packaging-25.0-py3-none-any.whl"
    shutil.copyfile(wheel, project / wheel.name)
    digest = hashlib.sha256(wheel.read_bytes()).hexdigest()
    source = 'lock-version = "1.0"\ncreated-by = "real-file-regression"\n[[packages]]\nname = "packaging"\nversion = "25.0"\nwheels = [{path = "' + wheel.name + '", hashes = {sha256 = "' + digest + '"}}]\n'
    (project / "pylock.toml").write_text(source)
    result = inspect(project)
    assert result["complete"] and result["pylocks"][0]["local_artifacts"][0]["status"] == "matched"
    with (project / wheel.name).open("ab") as stream:
        stream.write(b"\n")
    result = inspect(project)
    assert any(f["rule"] == "pylock-artifact-mismatch" for f in result["findings"])


def test_local_pylock_paths_cannot_escape_bundle(tmp_path):
    project = tmp_path / "local"
    project.mkdir()
    wheel = CORPUS / "packaging/packaging-25.0-py3-none-any.whl"
    digest = hashlib.sha256(wheel.read_bytes()).hexdigest()
    (project / "pylock.toml").write_text('lock-version = "1.0"\ncreated-by = "real-file-regression"\n[[packages]]\nname = "packaging"\nversion = "25.0"\nwheels = [{path = "../' + wheel.name + '", hashes = {sha256 = "' + digest + '"}}]\n')
    assert any(f["rule"] == "pylock-path-escape" for f in inspect(project)["findings"])


def test_pipenv_missing_category_is_incomplete_even_with_unchanged_manifest_hash(project):
    path = project / "Pipfile.lock"
    lock = json.loads(path.read_text())
    assert lock["develop"]
    lock.pop("develop")
    path.write_text(json.dumps(lock))
    result = inspect(project)
    assert result["pipenv"][0]["hash_matches"]
    assert any(f["rule"] == "lock-package-missing" for f in result["findings"])
    assert not result["complete"]


def test_pipenv_locked_package_cannot_select_an_unknown_index(project):
    path = project / "Pipfile.lock"
    lock = json.loads(path.read_text())
    next(iter(lock["default"].values()))["index"] = "absent-from-declared-sources"
    path.write_text(json.dumps(lock))
    assert not inspect(project)["complete"]
