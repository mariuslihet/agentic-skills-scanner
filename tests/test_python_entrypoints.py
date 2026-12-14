"""Repository source and explicit entrypoint/import-resolution mutations."""
import copy
import tomllib
from pathlib import Path

import pytest

from skill_scanner.graph import reference_graph

ROOT = Path(__file__).resolve().parents[1]


def inspect(project=None, bodies=None):
    manifest = copy.deepcopy(tomllib.loads((ROOT / "pyproject.toml").read_text()))
    if project is not None:
        manifest["project"] = project
    sources = {"skill_scanner/cli.py": (ROOT / "skill_scanner/cli.py").read_text(), **(bodies or {})}
    bundle = {"bodies": sources, "files": [{"path": p} for p in sources]}
    return reference_graph(bundle, {"pyproject.toml": manifest})


def test_actual_scanner_console_entrypoint():
    result = inspect()
    entry = result["entrypoints"][0]
    assert entry["target"] == "skill_scanner/cli.py" and entry["symbol_status"] == "defined"
    assert not any(f["rule"].startswith("entrypoint-") for f in result["findings"])


def test_gui_and_plugin_groups_resolve_actual_source():
    project = {"gui-scripts": {"scanner": "skill_scanner.cli:main"},
               "entry-points": {"scanner.plugins": {"cli": "skill_scanner.cli", "main": "skill_scanner.cli:main"}}}
    result = inspect(project)
    assert len(result["entrypoints"]) == 3
    assert {e["group"] for e in result["entrypoints"]} == {"gui_scripts", "scanner.plugins"}
    assert not any(f["rule"].startswith("entrypoint-") for f in result["findings"])


@pytest.mark.parametrize("project", [
    {"gui-scripts": []}, {"entry-points": []}, {"entry-points": {"console_scripts": {}}},
    {"scripts": {"bad": "skill_scanner.cli"}}, {"scripts": {"bad": "skill_scanner.cli:main()"}},
    {"scripts": {"bad": "skill_scanner.cli:../../escape"}}])
def test_invalid_python_entrypoints_are_explicit(project):
    assert any(f["rule"] == "entrypoint-invalid" for f in inspect(project)["findings"])


def test_nested_function_does_not_satisfy_exported_entrypoint():
    project = {"scripts": {"bad": "skill_scanner.cli:parse_list"}}
    # Select a nested function actually present in source if one exists; the requested absent export
    # remains an explicit mutation of the real module's command declaration.
    result = inspect(project)
    assert any(f["rule"] == "entrypoint-missing" for f in result["findings"])


def test_supplied_stdlib_shadow_is_reported_but_builtin_is_not_overridden():
    source = (ROOT / "tests/corpus/inline-script/create-python-mirror.py").read_text()
    # Actual source copied under a deliberately conflicting standard-library filename.
    result = inspect({}, {"argparse.py": source, "sys.py": source, "run.py": source})
    assert any(f["rule"] == "python-stdlib-shadow" and "argparse" in f["detail"] for f in result["findings"])
    assert all(e["target"] != "sys.py" for e in result["edges"])
