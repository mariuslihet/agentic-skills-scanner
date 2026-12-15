"""Pinned upstream uv/Poetry inputs; explicit drift, graph and artifact mutations."""
import copy
import hashlib
import json
import shutil
import tomllib
from pathlib import Path

import pytest

from skill_scanner.dependencies import dependency_inventory
from skill_scanner.inventory import inventory
from skill_scanner.python_locks import inspect_python_lock, poetry_content_hash, uv_manifest_matches

CORPUS = Path(__file__).parent / "corpus"


@pytest.fixture(params=["uv-lock", "poetry"])
def project(request, tmp_path):
    source = CORPUS / request.param
    target = tmp_path / request.param
    target.mkdir()
    for name in ("pyproject.toml", "uv.lock" if request.param == "uv-lock" else "poetry.lock"):
        shutil.copyfile(source / name, target / name)
    return target


def inspect(project):
    return dependency_inventory(inventory(project))


def test_real_python_lock_graphs_and_provenance(project):
    proof = json.loads((CORPUS / project.name / "provenance.json").read_text(encoding="utf-8-sig"))
    for name, digest in proof["files"].items():
        assert hashlib.sha256((CORPUS / project.name / name).read_bytes()).hexdigest() == digest
    result = inspect(project)
    row = result["python_locks"][0]
    assert row["complete"] and result["complete"]
    assert (row["packages"], row["artifacts"], len(row["edges"])) == ((102, 1039, 166) if project.name == "uv-lock" else (77, 1316, 81))
    if project.name == "poetry":
        assert row["manifest_hash_matches"] is True


def test_changed_dependency_declarations_are_detected(project):
    path = project / "pyproject.toml"
    body = path.read_text(encoding="utf-8")
    if project.name == "uv-lock":
        body = body.replace("ruff>=0.16.2", "ruff>=999.0.0")
    else:
        body = body.replace("poetry-core (==2.5.0)", "poetry-core (==2.4.0)")
    assert body != path.read_text(encoding="utf-8")
    path.write_text(body, encoding="utf-8")
    assert any(f["rule"] == "python-lock-manifest-drift" for f in inspect(project)["findings"])


@pytest.mark.parametrize("mutation", ["schema", "hash", "identity", "reference", "source"])
def test_invalid_or_unresolved_python_lock_metadata(project, mutation):
    path = project / ("uv.lock" if project.name == "uv-lock" else "poetry.lock")
    body = path.read_text(encoding="utf-8")
    if mutation == "schema":
        body = body.replace("version = 1", "version = 99", 1) if project.name == "uv-lock" else body.replace('lock-version = "2.1"', 'lock-version = "99"')
    elif mutation == "hash":
        body = body.replace('sha256:', 'sha256:x', 1)
    elif mutation == "identity":
        body = body.replace('version = "0.0.4"', 'version = "0.0.5"', 1) if project.name == "uv-lock" else body.replace('version = "4.15.1"', 'version = "4.15.2"', 1)
    elif mutation == "reference":
        body = body.replace('{ name = "idna",', '{ name = "idna-absent",', 1) if project.name == "uv-lock" else body.replace('idna = ">=2.8"', 'idna-absent = ">=2.8"', 1)
    else:
        body = body.replace('source = { registry = "https://pypi.org/simple" }', 'source = { git = "https://github.com/astral-sh/uv" }', 1) if project.name == "uv-lock" else body.replace('name = "anyio"', 'source = {type = "git", url = "https://github.com/agronholm/anyio"}\nname = "anyio"', 1)
    path.write_text(body, encoding="utf-8")
    result = inspect(project)
    assert not result["complete"] and not result["python_locks"][0]["complete"]


def test_actual_adjacent_wheel_is_bound_to_uv_hash_and_size(tmp_path):
    source = tomllib.loads((CORPUS / "uv-lock/uv.lock").read_text(encoding="utf-8"))
    package = next(p for p in source["package"] if p["name"] == "packaging")
    proof = json.loads((CORPUS / "python-lock-artifact/provenance.json").read_text(encoding="utf-8-sig"))
    shutil.copyfile(CORPUS / "python-lock-artifact" / proof["filename"], tmp_path / proof["filename"])
    bundle = inventory(tmp_path)
    findings = []
    def finding(rule, *args):
        findings.append(rule)
    # A reduced graph retains one actual upstream package, with no manufactured artifact pin.
    body = (CORPUS / "uv-lock/uv.lock").read_text(encoding="utf-8")
    chunk = next(part for part in body.split("[[package]]") if '\nname = "packaging"\n' in part)
    bundle["bodies"]["uv.lock"] = 'version = 1\nrevision = 5\n[[package]]' + chunk
    row = inspect_python_lock(bundle, "uv.lock", lambda *a, **k: None, finding)
    assert row["complete"] and row["local_artifacts"][0]["status"] == "matched"
    (tmp_path / proof["filename"]).write_bytes((tmp_path / proof["filename"]).read_bytes() + b"\n")
    changed = inventory(tmp_path)
    changed["bodies"]["uv.lock"] = bundle["bodies"]["uv.lock"]
    assert not inspect_python_lock(changed, "uv.lock", lambda *a, **k: None, finding)["complete"]
    assert "python-lock-artifact-mismatch" in findings


def test_uv_dependency_group_cycles_are_rejected():
    document = tomllib.loads((CORPUS / "uv-lock/pyproject.toml").read_text(encoding="utf-8"))
    lock = tomllib.loads((CORPUS / "uv-lock/uv.lock").read_text(encoding="utf-8"))
    package = next(p for p in lock["package"] if "editable" in p["source"])
    group = next(iter(document["dependency-groups"]))
    document["dependency-groups"][group] = [{"include-group": group}]
    with pytest.raises(ValueError, match="cycle"):
        uv_manifest_matches(document, package)
