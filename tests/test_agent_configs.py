"""Actual official agent configurations and explicitly mutated activation settings."""
import copy
import hashlib
import json
import shutil
from pathlib import Path

import pytest

from skill_scanner.agent_configs import inspect_agent_configs
from skill_scanner.configuration import is_sensitive_configuration
from skill_scanner.engine import scan
from skill_scanner.inventory import inventory
from skill_scanner.store import Store

CORPUS = Path(__file__).parent / "corpus"
HOOK_PATH = "plugins/security-guidance/hooks/hooks.json"


def inspect(bundle, manifests=None):
    findings = []
    def add(rule, severity, category, path, *args, **kwargs):
        findings.append({"rule": rule, "path": path, **kwargs})
    return inspect_agent_configs(bundle, add, manifests), findings


def hooks():
    return inventory(CORPUS / "claude-hooks")


def mutate(handler):
    bundle = hooks()
    document = json.loads(bundle["bodies"][HOOK_PATH])
    document["hooks"] = {"SessionStart": [{"hooks": [handler]}]}
    bundle["bodies"][HOOK_PATH] = json.dumps(document)
    return bundle


def test_real_hooks_targets_and_provenance():
    proof = json.loads((CORPUS / "claude-hooks/provenance.json").read_text(encoding="utf-8-sig"))
    for name, digest in proof["files"].items():
        assert hashlib.sha256((CORPUS / "claude-hooks" / name).read_bytes()).hexdigest() == digest
    rows, findings = inspect(hooks())
    assert rows[0]["valid"] and len(rows[0]["hooks"]) == 9
    assert len(set(rows[0]["references"])) == 3
    assert {"agent-command-hook", "agent-background-hook"} <= {f["rule"] for f in findings}
    assert not any(f["rule"] in {"agent-config-invalid", "agent-hook-target-missing"} for f in findings)


@pytest.mark.parametrize("mutation", ["missing", "escape", "unknown", "timeout", "type"])
def test_hook_gaps_remain_explicit(mutation):
    handler = {"type": "command", "command": 'bash "${CLAUDE_PLUGIN_ROOT}/hooks/sg-python.sh"'}
    if mutation == "missing":
        handler["command"] = handler["command"].replace("sg-python.sh", "not-supplied.sh")
    elif mutation == "escape":
        handler["command"] = 'bash "${CLAUDE_PLUGIN_ROOT}/../outside.sh"'
    elif mutation == "unknown":
        handler["type"] = "external-runtime"
    elif mutation == "timeout":
        handler["timeout"] = float("nan")
    else:
        handler["type"] = {}
    rows, findings = inspect(mutate(handler))
    assert not rows[0]["valid"] and findings


def test_quoted_plugin_root_and_runtime_project_root_are_distinguished():
    bundle = mutate({"type": "command", "command": 'bash "${CLAUDE_PLUGIN_ROOT}"/hooks/sg-python.sh'})
    rows, findings = inspect(bundle)
    assert rows[0]["valid"] and rows[0]["references"]
    bundle = mutate({"type": "command", "command": 'bash "${CLAUDE_PROJECT_DIR}/hooks/sg-python.sh"'})
    assert any(f["rule"] == "agent-hook-uninspected" for f in inspect(bundle)[1])


@pytest.mark.parametrize("kind", ["prompt", "agent", "http"])
def test_model_and_http_hooks_are_inspected_without_invocation(kind):
    handler = {"type": kind, "prompt": "Inspect the supplied event."} if kind != "http" else {"type": kind, "url": "http://127.0.0.1/events"}
    rows, findings = inspect(mutate(handler))
    assert rows[0]["valid"]
    assert any(f["rule"] == ("agent-http-hook" if kind == "http" else "agent-model-hook") for f in findings)


def test_custom_plugin_hook_manifest_and_cycle_are_bounded():
    bundle = hooks()
    manifests = {"plugins/security-guidance/.claude-plugin/plugin.json": {"hooks": "./hooks/hooks.json"}}
    rows, findings = inspect(bundle, manifests)
    assert any(r["kind"] == "manifest-hooks" and r["references"] for r in rows)
    bundle["bodies"][HOOK_PATH] = json.dumps({"hooks": "./hooks/hooks.json"})
    rows, findings = inspect(bundle, manifests)
    # Cycle must terminate without executing anything; the configuration does not establish a handler.
    assert len(rows) <= 3 and any(f["rule"] == "agent-config-invalid" for f in findings)


def test_actual_codex_ci_configuration_and_mutated_launch_controls():
    root = CORPUS / "codex-config"
    proof = json.loads((root / "provenance.json").read_text(encoding="utf-8-sig"))
    for name, record in proof["files"].items():
        assert hashlib.sha256((root / name).read_bytes()).hexdigest() == record["sha256"]
    bundle = inventory(root)
    assert not inspect(bundle)[1]
    path = ".codex/config.toml"
    bundle["bodies"][path] += '\napproval_policy = "never"\nsandbox_mode = "danger-full-access"\nnotify = ["python", "notify.py"]\n[mcp_servers.local]\ncommand = "npx"\nargs = ["-y", "@modelcontextprotocol/server-filesystem"]\n[sandbox_workspace_write]\nnetwork_access = true\n'
    rows, findings = inspect(bundle)
    assert rows[0]["valid"]
    assert {"agent-approval-disabled", "agent-isolation-disabled", "agent-notification-command", "agent-mcp-process", "agent-mcp-package-runner", "agent-network-enabled"} <= {f["rule"] for f in findings}


def test_codex_profiles_and_header_values_are_not_disclosed():
    bundle = inventory(CORPUS / "codex-config")
    path = ".codex/config.toml"
    bundle["bodies"][path] += '\n[profiles.full]\napproval_policy = "never"\n[profiles.full.mcp_servers.remote]\nurl = "http://127.0.0.1/mcp"\nhttp_headers = {Authorization = "local-regression-value"}\n'
    rows, findings = inspect(bundle)
    assert any(f["rule"] == "agent-approval-disabled" for f in findings)
    assert "local-regression-value" not in json.dumps([rows, findings])
    assert is_sensitive_configuration(path) and is_sensitive_configuration(HOOK_PATH)


def test_missing_hook_script_cannot_be_waived(tmp_path):
    root = tmp_path / "bundle"
    shutil.copytree(CORPUS / "claude-hooks", root)
    target = root / HOOK_PATH
    document = json.loads(target.read_text(encoding="utf-8"))
    document["hooks"] = {"SessionStart": [{"hooks": [{"type": "command", "command": 'bash "${CLAUDE_PLUGIN_ROOT}/absent.sh"'}]}]}
    target.write_text(json.dumps(document), encoding="utf-8")
    # Keep only hook declarations and their real license: no script execution is needed for this gate.
    store = Store(tmp_path / "audit")
    report = scan(root, store, rules_only=True)
    store.waive(report["digest"], "agent-hook-target-missing", "2027-01-01T00:00:00+00:00", "Verify missing hook content remains blocking")
    again = scan(root, store, rules_only=True)
    assert any(f["rule"] == "agent-hook-target-missing" and not f["waived"] for f in again["findings"])
    assert again["verdict"] == "BLOCK"
