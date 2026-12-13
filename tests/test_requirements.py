"""Published release-tools requirements and explicitly mutated parser regressions."""

import hashlib
import json
import shutil
import zipfile
from pathlib import Path

import pytest

from skill_scanner.advisories import import_advisory
from skill_scanner.dependencies import cyclone_dx, dependency_inventory
from skill_scanner.engine import scan
from skill_scanner.inventory import inventory
from skill_scanner.requirements import logical_lines
from skill_scanner.store import Store


ROOT = Path(__file__).resolve().parents[1]
CORPUS = Path(__file__).parent / "corpus" / "requirements"
SOURCE = (CORPUS / "requirements.txt").read_text(encoding="utf-8")
DECLARATIONS = [text for _, text in logical_lines(SOURCE) if not text.startswith("-")]
FIRST = DECLARATIONS[0]
FIRST_REQUIREMENT = FIRST.partition(" --")[0].strip()
FIRST_NAME, FIRST_VERSION = FIRST_REQUIREMENT.split("==")


@pytest.fixture
def project(tmp_path):
    target = tmp_path / "project"
    target.mkdir()
    shutil.copyfile(CORPUS / "requirements.txt", target / "requirements.txt")
    return target


def write(project, name, text):
    path = project / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text + "\n", encoding="utf-8")


def inspect(project):
    return dependency_inventory(inventory(project))


def rules(result):
    return {f["rule"] for f in result["findings"]}


def test_real_hashed_requirements_provenance_and_scan_pipeline(project, installed, tmp_path):
    provenance = json.loads((CORPUS / "provenance.json").read_text(encoding="utf-8-sig"))
    for filename, digest in provenance["files"].items():
        assert hashlib.sha256((CORPUS / filename).read_bytes()).hexdigest() == digest
    shutil.copyfile(installed / "terminal-ops/SKILL.md", project / "SKILL.md")
    store = Store(tmp_path / "db")
    import_advisory(store, ROOT / "resources/advisories/GHSA-8q59-q68h-6hv4.json")
    report = scan(project, store, rules_only=True, advisories=True)
    result = report["dependencies"]
    assert result["complete"] and len(result["components"]) == len(DECLARATIONS) == 43
    assert all(c["version"] and c["integrity"] for c in result["components"])
    assert result["requirements_graph"]["hash_mode_roots"] == ["requirements.txt"]
    assert any(c["name"] == FIRST_NAME and c["version"] == FIRST_VERSION for c in cyclone_dx(report)["components"])
    assert any(c["package"] == FIRST_NAME and c["version"] == FIRST_VERSION for c in report["advisory_check"]["packages"])
    assert store.verify()["entries"] >= 2


def test_relative_includes_resolve_inside_bundle(project):
    write(project, "requirements.txt", "-r config/inner.txt")
    write(project, "config/inner.txt", "--requirement=../pins.txt")
    write(project, "pins.txt", SOURCE)
    result = inspect(project)
    assert result["complete"] and len(result["components"]) == 43
    assert {e["target"] for e in result["requirements_graph"]["edges"]} == {"config/inner.txt", "pins.txt"}


@pytest.mark.parametrize("filename", ["constraints.txt", "requirements-pins.txt"])
def test_constraints_do_not_become_installed_packages(project, filename):
    write(project, "requirements.txt", "-c " + filename + "\n" + FIRST)
    write(project, filename, DECLARATIONS[1])
    result = inspect(project)
    assert result["complete"] and len(result["components"]) == 1
    assert result["components"][0]["name"] == FIRST_NAME
    assert result["requirements_graph"]["constraints"]


def test_constraint_conflict_remains_blocking_under_allow_policy(project, installed, tmp_path):
    write(project, "requirements.txt", "-c constraints.txt\n" + FIRST)
    write(project, "constraints.txt", FIRST_NAME + "<" + FIRST_VERSION)
    shutil.copyfile(installed / "terminal-ops/SKILL.md", project / "SKILL.md")
    policy_path = tmp_path / "allow.json"
    policy_path.write_text(json.dumps({level: "ALLOW" for level in ("LOW", "MEDIUM", "HIGH", "CRITICAL")}))
    report = scan(project, Store(tmp_path / "db"), rules_only=True, policy=policy_path)
    assert "requirements-pin-conflict" in {f["rule"] for f in report["findings"]}
    assert report["verdict"] == "BLOCK" and not report["coverage"]["complete"]


@pytest.mark.parametrize("mutation", ["missing", "unpinned", "weak", "malformed"])
def test_hash_checking_failures_are_incomplete(project, mutation):
    declarations = list(DECLARATIONS)
    expected = "requirements-hash-" + {"missing": "missing", "unpinned": "unpinned", "weak": "invalid", "malformed": "invalid"}[mutation]
    if mutation == "missing":
        declarations[0] = FIRST_REQUIREMENT
    elif mutation == "unpinned":
        declarations[0] = FIRST.replace("==", ">=", 1)
    elif mutation == "weak":
        declarations[0] = FIRST.replace("sha256:", "sha1:", 1)
    else:
        declarations[0] = FIRST.replace("sha256:", "sha256:x", 1)
    write(project, "requirements.txt", "\n".join(declarations))
    result = inspect(project)
    assert expected in rules(result) and not result["complete"]


@pytest.mark.parametrize("target,expected", [
    ("../outside.txt", "requirements-include-path-escape"),
    ("missing.txt", "requirements-include-missing"),
    ("https://github.com/python/release-tools/raw/main/requirements.txt", "requirements-include-remote"),
])
def test_unsafe_or_unavailable_includes_are_not_followed(project, target, expected):
    write(project, "requirements.txt", "-r " + target)
    result = inspect(project)
    assert expected in rules(result) and not result["complete"] and not result["components"]


def test_cycles_and_archive_boundaries(project, tmp_path):
    write(project, "requirements.txt", "-r base.txt")
    write(project, "base.txt", "-r requirements.txt")
    result = inspect(project)
    assert "requirements-include-cycle" in rules(result) and not result["complete"]
    target = tmp_path / "requirements.zip"
    with zipfile.ZipFile(target, "w") as archive:
        archive.writestr("requirements.txt", "-r ../requirements.txt\n")
    result = inspect(target)
    assert "requirements-include-path-escape" in rules(result) and not result["complete"]


def test_nested_requirement_resets_constraint_mode(project):
    write(project, "requirements.txt", "-c constraints.txt")
    write(project, "constraints.txt", "-r base.txt")
    write(project, "base.txt", FIRST)
    result = inspect(project)
    assert result["complete"] and len(result["components"]) == 1
    assert result["components"][0]["name"] == FIRST_NAME


def test_environment_and_unknown_options_block_inspection(project):
    write(project, "requirements.txt", "--index-url ${PIP_INDEX_URL}\n" + FIRST)
    assert "requirements-environment-unresolved" in rules(inspect(project))
    write(project, "requirements.txt", FIRST + " --config-settings=build-option=review")
    result = inspect(project)
    assert "requirements-option-uninspected" in rules(result) and not result["complete"]


def test_source_and_tls_directives_are_reviewed(project):
    write(project, "requirements.txt", "--trusted-host pypi.org\n--extra-index-url http://pypi.org/simple\n" + FIRST)
    assert {"pip-trusted-host", "pip-extra-index", "pip-cleartext-index"} <= rules(inspect(project))


@pytest.mark.parametrize("value,expected", [(":none:", False), (":all:", True)])
def test_source_build_control_distinguishes_reset_from_source_request(project, value, expected):
    write(project, "requirements.txt", "--no-binary " + value + "\n" + FIRST)
    assert ("dependency-install-script" in rules(inspect(project))) is expected


def test_markers_are_retained_without_evaluating_operator_environment(project):
    suffix = FIRST.partition(" --")[2]
    write(project, "requirements.txt", "-c constraints.txt\n" + FIRST_REQUIREMENT + '; python_version < "3.12" --' + suffix)
    write(project, "constraints.txt", FIRST_NAME + "<" + FIRST_VERSION + '; python_version >= "3.12"')
    result = inspect(project)
    assert result["complete"] and "requirements-pin-conflict" not in rules(result)
    assert 'python_version < "3.12"' in result["components"][0]["constraints"][0]


def test_pep508_project_dependencies_use_real_version_parser(project):
    shutil.copyfile(ROOT / "pyproject.toml", project / "pyproject.toml")
    original = (project / "pyproject.toml").read_text()
    # Replace an actual declared package constraint with its marker-qualified equivalent.
    original = original.replace('"blake3==1.0.12"', '\'blake3==1.0.12,>=1.0; python_version >= "3.10"\'')
    write(project, "pyproject.toml", original)
    result = inspect(project)
    component = next(c for c in result["components"] if c["name"] == "blake3")
    assert component["version"] == "1.0.12" and "dependency-parse-error" not in rules(result)


def test_comment_continuation_does_not_hide_the_next_requirement(project):
    write(project, "requirements.txt", "# comment ending with a backslash \\\n" + FIRST)
    result = inspect(project)
    assert result["complete"] and len(result["components"]) == 1


def test_unterminated_lines_and_work_budgets_are_explicit(project):
    write(project, "requirements.txt", FIRST_REQUIREMENT + " \\")
    result = inspect(project)
    assert "dependency-parse-error" in rules(result) and not result["complete"]
    write(project, "requirements.txt", "\n".join([FIRST] * 10001))
    result = inspect(project)
    assert "requirements-inspection-limit" in rules(result) and not result["complete"]
