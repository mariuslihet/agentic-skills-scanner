"""Real upstream workflow inspection, plus explicitly mutated regression cases."""

import hashlib
import json
import shutil
from pathlib import Path

import pytest
import yaml

from skill_scanner.engine import scan
from skill_scanner.store import Store
from skill_scanner.workflows import WorkflowLoader, parse_workflow, script_injection


CORPUS = Path(__file__).parent / "corpus" / "checkout"


@pytest.fixture
def workflow_bundle(installed, tmp_path):
    bundle = tmp_path / "skill"
    shutil.copytree(installed / "terminal-ops", bundle)
    destination = bundle / ".github" / "workflows" / "test.yml"
    destination.parent.mkdir(parents=True)
    shutil.copyfile(CORPUS / "test.yml", destination)
    return bundle, destination, Store(tmp_path / "db")


def load_document(path):
    return yaml.load(path.read_text(encoding="utf-8"), Loader=WorkflowLoader)


def write_document(path, document):
    path.write_text(yaml.safe_dump(document, sort_keys=False), encoding="utf-8")


def test_real_upstream_workflow_has_pinned_provenance_and_source_locations(workflow_bundle):
    provenance = json.loads((CORPUS / "provenance.json").read_text(encoding="utf-8-sig"))
    assert hashlib.sha256((CORPUS / "test.yml").read_bytes()).hexdigest() == provenance["sha256"]
    bundle, path, store = workflow_bundle
    body = path.read_text(encoding="utf-8")
    document, _ = parse_workflow(body)
    assert "on" in document and True not in document
    report = scan(bundle, store, rules_only=True)
    findings = [f for f in report["findings"] if f["category"] == "ci-supply-chain"]
    rules = {f["rule"] for f in findings}
    assert {"workflow-action-unpinned", "workflow-container-unpinned", "workflow-default-permissions"} <= rules
    assert "workflow-config-invalid" not in rules
    action = next(f for f in findings if f["rule"] == "workflow-action-unpinned")
    assert "uses:" in body.splitlines()[action["line"] - 1]
    assert action["snippet"] == ""
    assert "workflow-privileged-checkout" not in rules


def test_full_upstream_commit_pin_is_accepted(workflow_bundle):
    bundle, path, store = workflow_bundle
    document = load_document(path)
    sha = json.loads((CORPUS / "provenance.json").read_text(encoding="utf-8-sig"))["commit"]
    # Keep one upstream job, replacing only the mutable action refs with the actual upstream commit.
    document["jobs"] = {"build": document["jobs"]["build"]}
    # Explicit job permissions also remove dependence on repository defaults.
    document.pop("permissions", None)
    document["jobs"]["build"]["permissions"] = {"contents": "read"}
    document["jobs"]["build"]["steps"] = [
        step for step in document["jobs"]["build"]["steps"]
        if step.get("uses", "").startswith("actions/checkout@")]
    document["jobs"]["build"]["steps"][0]["uses"] = "actions/checkout@" + sha
    write_document(path, document)
    report = scan(bundle, store, rules_only=True)
    assert not any(f["category"] == "ci-supply-chain" for f in report["findings"])


def test_mutated_privileged_checkout_and_script_input_are_detected(workflow_bundle):
    bundle, path, store = workflow_bundle
    document = load_document(path)
    document["on"] = {"pull_request_target": {}}
    document["permissions"] = {"contents": "write"}
    build = document["jobs"]["build"]
    build["runs-on"] = ["self-hosted", "linux"]
    checkout = next(step for step in build["steps"] if step.get("uses", "").startswith("actions/checkout@"))
    checkout["with"] = {"ref": "${{ github.event.pull_request.head.sha }}"}
    # Deliberately move a direct input expression into an existing shell command.
    build["steps"][-1]["run"] = 'echo "${{ github.event.pull_request.title }}"'
    write_document(path, document)
    report = scan(bundle, store, rules_only=True)
    assert {"workflow-privileged-checkout", "workflow-script-injection", "workflow-write-permissions",
            "workflow-untrusted-self-hosted"} <= {f["rule"] for f in report["findings"]}
    # An environment handoff avoids textual substitution into executable code.
    build["steps"][-1]["env"] = {"PR_TITLE": "${{ github.event.pull_request.title }}"}
    build["steps"][-1]["run"] = 'printf "%s\\n" "$PR_TITLE"'
    write_document(path, document)
    assert not any(f["rule"] == "workflow-script-injection" for f in scan(bundle, store, rules_only=True)["findings"])


def test_mutated_container_and_reusable_workflow_are_detected(workflow_bundle):
    bundle, path, store = workflow_bundle
    document = load_document(path)
    # The upstream service image is retained; only host access is changed.
    document["jobs"]["test-proxy"]["container"]["options"] = "--privileged"
    document["jobs"]["reusable"] = {
        "uses": "actions/checkout/.github/workflows/test.yml@main", "secrets": "inherit"}
    write_document(path, document)
    report = scan(bundle, store, rules_only=True)
    rules = {f["rule"] for f in report["findings"]}
    assert {"workflow-privileged-container", "workflow-secrets-inherit", "workflow-action-unpinned"} <= rules


@pytest.mark.parametrize("suffix", ["\njobs: {}\n", "\nenv: &shared {}\ndefaults: *shared\n", "\n  broken: [\n"])
def test_ambiguous_or_malformed_workflow_blocks(workflow_bundle, suffix):
    bundle, path, store = workflow_bundle
    path.write_text(path.read_text(encoding="utf-8") + suffix, encoding="utf-8")
    report = scan(bundle, store, rules_only=True)
    assert any(f["rule"] == "workflow-config-invalid" for f in report["findings"])
    assert report["verdict"] == "BLOCK" and not report["coverage"]["complete"]


def test_composite_action_steps_are_inspected(workflow_bundle):
    bundle, path, store = workflow_bundle
    document = load_document(path)
    # Extract the real upstream build steps into a composite execution surface.
    action = bundle / "action.yml"
    write_document(action, {"name": document["name"],
                            "runs": {"using": "composite", "steps": document["jobs"]["build"]["steps"]}})
    report = scan(bundle, store, rules_only=True)
    assert any(f["rule"] == "workflow-action-unpinned" and f["path"] == "action.yml" for f in report["findings"])


def test_workflow_parser_bounds_and_expression_notation():
    body = (CORPUS / "test.yml").read_text(encoding="utf-8")
    with pytest.raises(ValueError):
        parse_workflow(body * 100)
    assert script_injection('echo "${{ github[\'event\'][\'pull_request\'][\'title\'] }}"')
    assert not script_injection('echo "${{ github.event.pull_request.head.sha }}"')
    assert not script_injection("${{" * 20000)
