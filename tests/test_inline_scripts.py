"""Actual uv maintenance scripts with standardized inline metadata."""

import hashlib
import json
import shutil
from pathlib import Path

import pytest

from skill_scanner.analysis import analyze
from skill_scanner.dependencies import dependency_inventory, cyclone_dx
from skill_scanner.engine import scan
from skill_scanner.inventory import inventory
from skill_scanner.store import Store


CORPUS = Path(__file__).parent / "corpus" / "inline-script"
SOURCE = (CORPUS / "create-python-mirror.py").read_text(encoding="utf-8")


@pytest.fixture
def project(tmp_path):
    target = tmp_path / "project"
    target.mkdir()
    (target / "maintenance.py").write_text(SOURCE, encoding="utf-8")
    return target


def inspect(project):
    return dependency_inventory(inventory(project))


def test_real_inline_script_metadata_provenance_inventory_and_sbom(project, tmp_path):
    provenance = json.loads((CORPUS / "provenance.json").read_text(encoding="utf-8-sig"))
    assert hashlib.sha256((CORPUS / "LICENSE-MIT").read_bytes()).hexdigest() == provenance["license_sha256"]
    for source in provenance["scripts"]:
        assert hashlib.sha256((CORPUS / source["file"]).read_bytes()).hexdigest() == source["sha256"]
        shutil.copyfile(CORPUS / source["file"], project / source["file"])
    report = scan(project, Store(tmp_path / "db"), rules_only=True)
    result = report["dependencies"]
    assert result["complete"] and len(result["inline_scripts"]) == 4
    assert {c["name"] for c in result["components"]} == {"gitpython", "httpx", "tqdm"}
    assert all(c["origins"] == ["inline-script"] for c in result["components"])
    assert "manifest-missing" not in {f["rule"] for f in report["findings"]}
    assert any(c["name"] == "httpx" for c in cyclone_dx(report)["components"])


@pytest.mark.parametrize("mutation", ["duplicate", "toml", "dependency", "python", "tool-type"])
def test_ambiguous_or_invalid_inline_metadata_blocks(project, mutation):
    source = SOURCE
    if mutation == "duplicate":
        block = SOURCE[SOURCE.index("# /// script"):SOURCE.index("# ///\n", SOURCE.index("# /// script")) + len("# ///\n")]
        source += "\n" + block
    elif mutation == "toml":
        source = source.replace('# dependencies = [', '# dependencies = invalid [', 1)
    elif mutation == "dependency":
        source = source.replace('"httpx"', '"httpx ??? invalid"', 1)
    elif mutation == "python":
        source = source.replace('# requires-python = ">=3.8"', '# requires-python = "not-a-version"', 1)
    else:
        source = source.replace('# no-build = true', '# no-build = "true"', 1)
    (project / "maintenance.py").write_text(source)
    result = inspect(project)
    assert not result["complete"] and any(f["rule"] == "inline-script-invalid" for f in result["findings"])


def test_unknown_type_and_unclosed_blocks_are_not_dependency_sources(project):
    (project / "maintenance.py").write_text(SOURCE.replace("# /// script", "# /// private-format", 1))
    assert inspect(project)["components"] == []
    (project / "maintenance.py").write_text(SOURCE.replace("# ///\n", "", 1))
    result = inspect(project)
    assert result["components"] == []
    assert any(f["rule"] == "inline-script-unclosed" for f in result["findings"])


def test_inline_custom_sources_are_explicitly_unresolved(project):
    source = SOURCE.replace("# ///\n", '# [tool.uv.sources]\n# httpx = { git = "https://github.com/encode/httpx" }\n# ///\n', 1)
    (project / "maintenance.py").write_text(source)
    result = inspect(project)
    assert not result["complete"] and any(f["rule"] == "inline-script-source-unresolved" for f in result["findings"])


def test_gui_python_script_gets_ast_and_function_analysis_without_name_collision(project):
    (project / "maintenance.pyw").write_text(SOURCE)
    report = analyze(inventory(project))
    assert any(edge["source"] == "maintenance.pyw" for edge in report["references"]["edges"])
    functions_with_both = report["flow_analysis"]["functions"]
    (project / "maintenance.py").unlink()
    gui = analyze(inventory(project))
    assert gui["flow_analysis"]["functions"] > 0
    assert functions_with_both == 2 * gui["flow_analysis"]["functions"]
