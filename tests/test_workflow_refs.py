"""Actual upstream composite action and explicit execution-reference mutations."""
import hashlib
import json
from pathlib import Path

import pytest
import yaml

from skill_scanner.workflow_refs import inspect_workflow_references
from skill_scanner.workflows import inspect_workflows, parse_workflow
from skill_scanner.containers import inspect_containers
from skill_scanner.engine import scan
from skill_scanner.store import Store

CORPUS = Path(__file__).parent / "corpus/local-action"


def inspect(bodies):
    findings = []
    def add(rule, severity, category, path, *args, **kwargs):
        findings.append({"rule": rule, "path": path, **kwargs})
    result = inspect_workflow_references(bodies, add)
    return result, findings, add


def test_real_composite_action_provenance():
    proof = json.loads((CORPUS / "provenance.json").read_text(encoding="utf-8-sig"))
    assert hashlib.sha256((CORPUS / "action.yml").read_bytes()).hexdigest() == proof["sha256"]
    result, findings, _ = inspect({".github/actions/toolchain/action.yml": (CORPUS / "action.yml").read_text()})
    assert len(result["nodes"]) == 1 and not findings


def caller(value, workflow=False):
    job = {"uses": value} if workflow else {"runs-on": "ubuntu-latest", "steps": [{"uses": value}]}
    return yaml.safe_dump({"on": "workflow_call", "jobs": {"build": job}})


def test_local_action_graph_and_archive_scope():
    for prefix in ("", "project/", "outer.zip!/project/"):
        bodies = {prefix + ".github/workflows/test.yml": caller("./.github/actions/toolchain"),
                  prefix + ".github/actions/toolchain/action.yml": (CORPUS / "action.yml").read_text()}
        result, findings, _ = inspect(bodies)
        assert not findings and result["edges"][0]["target"] == prefix + ".github/actions/toolchain/action.yml"


@pytest.mark.parametrize("reference", ["./absent", "./../outside", "./action@main", "$/action"])
def test_missing_or_unsafe_action_reference(reference):
    _, findings, _ = inspect({".github/workflows/test.yml": caller(reference)})
    assert findings and all(f["rule"].startswith("workflow-reference-") for f in findings)


def test_reusable_cycle_and_event_contract():
    bodies = {".github/workflows/a.yml": caller("./.github/workflows/b.yml", True),
              ".github/workflows/b.yml": caller("$/.github/workflows/a.yml", True)}
    _, findings, _ = inspect(bodies)
    assert any(f["rule"] == "workflow-reference-cycle" for f in findings)
    doc = parse_workflow(bodies[".github/workflows/b.yml"])[0]
    doc["on"] = "push"
    bodies[".github/workflows/b.yml"] = yaml.safe_dump(doc)
    _, findings, _ = inspect(bodies)
    assert any("workflow_call" in f["detail"] for f in findings)


def test_node_entrypoint_missing_and_ambiguous_metadata():
    doc = parse_workflow((CORPUS / "action.yml").read_text())[0]
    doc["runs"] = {"using": "node24", "main": "dist/index.js", "post": "../outside.js"}
    bodies = {"action.yml": yaml.safe_dump(doc), "dist/index.js": ""}
    _, findings, _ = inspect(bodies)
    assert any(f["rule"] == "workflow-reference-invalid" for f in findings)
    doc["runs"].pop("post")
    bodies["action.yml"] = yaml.safe_dump(doc)
    assert not inspect(bodies)[1]
    bodies.pop("dist/index.js")
    assert inspect(bodies)[1][0]["rule"] == "workflow-reference-missing"
    bodies = {".github/workflows/test.yml": caller("./action"), "action/action.yml": yaml.safe_dump(doc),
              "action/action.yaml": yaml.safe_dump(doc)}
    assert any("ambiguous" in f["detail"] for f in inspect(bodies)[1])


def test_docker_action_custom_build_file_is_inspected():
    doc = parse_workflow((CORPUS / "action.yml").read_text())[0]
    doc["runs"] = {"using": "docker", "image": "build.container"}
    # Real checked-in container source, under an explicitly renamed action build file.
    docker = Path(__file__).parent / "corpus/containers/Dockerfile.python"
    bodies = {"action.yml": yaml.safe_dump(doc), "build.container": docker.read_text()}
    result, findings, add = inspect(bodies)
    containers = inspect_containers(bodies, add, result["dockerfiles"])
    assert result["dockerfiles"] == ["build.container"] and len(containers["dockerfiles"]) == 1


def test_malformed_yaml_is_reported_without_crash():
    assert inspect({"action.yml": "runs: ["})[1][0]["rule"] == "workflow-reference-invalid"


def test_github_script_interpolation_is_detected():
    doc = parse_workflow(caller("actions/github-script@main"))[0]
    doc["jobs"]["build"]["steps"][0]["with"] = {"script": "console.log('${{ github.event.issue.title }}')"}
    bodies = {".github/workflows/test.yml": yaml.safe_dump(doc)}
    _, findings, add = inspect(bodies)
    inspect_workflows(bodies, add)
    assert any(f["rule"] == "workflow-script-injection" for f in findings)


def test_root_action_reference_is_resolved():
    bodies = {".github/workflows/test.yml": caller("./"), "action.yml": (CORPUS / "action.yml").read_text()}
    result, findings, _ = inspect(bodies)
    assert not findings and result["edges"][0]["target"] == "action.yml"


def test_missing_action_code_cannot_be_waived(tmp_path):
    root = tmp_path / "bundle"
    root.mkdir()
    source = parse_workflow((CORPUS / "action.yml").read_text())[0]
    source["runs"] = {"using": "node24", "main": "dist/index.js"}
    (root / "action.yml").write_text(yaml.safe_dump(source))
    package = Path(__file__).parent / "corpus/yarn/package.json"
    (root / "package.json").write_bytes(package.read_bytes())
    store = Store(tmp_path / "audit")
    before = scan(root, store, rules_only=True)
    store.waive(before["digest"], "workflow-reference-missing", "2027-01-01T00:00:00+00:00",
                "Regression check: missing executable content must remain blocking")
    after = scan(root, store, rules_only=True)
    gaps = [f for f in after["findings"] if f["rule"] == "workflow-reference-missing"]
    assert gaps and all(not f["waived"] for f in gaps)
    assert after["verdict"] == "BLOCK" and not after["coverage"]["complete"]
