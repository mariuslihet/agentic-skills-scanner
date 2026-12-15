"""Actual upstream developer configurations with explicit activation mutations."""
import copy
import hashlib
import json
from pathlib import Path

import pytest
import yaml

from skill_scanner.containers import inspect_containers
from skill_scanner.devcontainers import inspect_devcontainers
from skill_scanner.inventory import inventory
from skill_scanner.jsonc_data import parse_jsonc
from skill_scanner.precommit import inspect_precommit
from skill_scanner.uv_config import inspect_uv_configuration
from skill_scanner.yaml_data import parse_yaml_mapping
from skill_scanner.analysis import analyze

CORPUS = Path(__file__).parent / "corpus"
DEVPATH = ".devcontainer/devcontainer.json"


def collector():
    findings = []
    def add(rule, severity, category, path, *args, **kwargs):
        findings.append({"rule": rule, "path": path, **kwargs})
    return findings, add


def dev(document=None, extras=None):
    bundle = inventory(CORPUS / "devcontainer")
    if document is not None:
        bundle["bodies"][DEVPATH] = json.dumps(document)
    bundle["bodies"].update(extras or {})
    findings, add = collector()
    return inspect_devcontainers(bundle, add), findings, add, bundle


def test_real_devcontainer_jsonc_and_provenance():
    proof = json.loads((CORPUS / "devcontainer/provenance.json").read_text(encoding="utf-8-sig"))
    for name, digest in proof["files"].items():
        assert hashlib.sha256((CORPUS / "devcontainer" / name).read_bytes()).hexdigest() == digest
    result, findings, _, _ = dev()
    assert result["configurations"][0]["valid"]
    assert {"devcontainer-image-unpinned", "devcontainer-lifecycle-command", "devcontainer-editor-extensions"} <= {f["rule"] for f in findings}


def test_jsonc_comments_trailing_commas_and_string_boundaries():
    real = (CORPUS / "devcontainer" / DEVPATH).read_text(encoding="utf-8")
    expected = parse_jsonc(real)
    encoded = json.dumps(expected)
    mutated = '/* start */' + encoded[:-1] + ', // trailing\n}'
    assert parse_jsonc(mutated) == expected
    assert parse_jsonc('{"url":"https://github.com/a//b/*literal*/",}')['url'].endswith('/*literal*/')


@pytest.mark.parametrize("body", ['{"a":1,"a":2}', '{/* unterminated', '{"a":"unterminated}', '{"x":NaN}', '[1]'])
def test_jsonc_invalid_forms_cannot_silently_pass(body):
    with pytest.raises(ValueError):
        parse_jsonc(body)


def test_devcontainer_host_commands_mounts_and_runtime_options():
    document = parse_jsonc((CORPUS / "devcontainer" / DEVPATH).read_text(encoding="utf-8"))
    document.update({"initializeCommand": ["git", "status"], "privileged": True,
                     "runArgs": ["--network=host"], "mounts": ["type=bind,source=/,target=/host", {"source": "/var/run/docker.sock", "target": "/engine"},
                     "source=${localEnv:HOME}/.ssh,target=/root/.ssh,type=bind"],
                     "remoteEnv": {"NODE_TLS_REJECT_UNAUTHORIZED": "0", "NODE_OPTIONS": "--require local.cjs"}})
    result, findings, _, _ = dev(document)
    assert result["configurations"][0]["valid"]
    assert {"devcontainer-host-command", "devcontainer-privileged", "devcontainer-host-root-mount", "devcontainer-engine-socket",
            "devcontainer-sensitive-mount", "devcontainer-tls-bypass", "devcontainer-module-preload"} <= {f["rule"] for f in findings}


@pytest.mark.parametrize("reference", ["../../outside", "${ENV}/Dockerfile", "absent.container"])
def test_devcontainer_missing_or_escaping_builds_block(reference):
    document = {"build": {"dockerfile": reference}}
    result, findings, _, _ = dev(document)
    assert not result["configurations"][0]["valid"]
    assert {f["rule"] for f in findings} & {"devcontainer-path-escape", "devcontainer-reference-missing"}


def test_custom_build_and_compose_references_enter_existing_inspectors():
    document = {"build": {"dockerfile": "build.source", "context": ".."}, "dockerComposeFile": "launch.source"}
    extras = {".devcontainer/build.source": (CORPUS / "containers/Dockerfile.python").read_text(encoding="utf-8"),
              ".devcontainer/launch.source": (CORPUS / "containers/compose.immich.yaml").read_text(encoding="utf-8")}
    result, findings, add, bundle = dev(document, extras)
    assert result["configurations"][0]["valid"]
    containers = inspect_containers(bundle["bodies"], add, result["dockerfiles"], result["compose"])
    assert len(containers["dockerfiles"]) >= 1 and len(containers["compose"]) == 1


def test_actual_feature_installer_and_engine_socket_are_detected():
    root = CORPUS / "devcontainer-feature"
    proof = json.loads((root / "provenance.json").read_text(encoding="utf-8-sig"))
    for name, record in proof["files"].items():
        assert hashlib.sha256((root / name).read_bytes()).hexdigest() == record["sha256"]
    findings, add = collector()
    result = inspect_devcontainers(inventory(root), add)
    assert result["configurations"][0]["valid"]
    assert {"devcontainer-feature-installer", "devcontainer-engine-socket"} <= {f["rule"] for f in findings}


def precommit(document=None, extras=None):
    bundle = inventory(CORPUS / "pre-commit")
    if document is not None:
        bundle["bodies"][".pre-commit-config.yaml"] = yaml.safe_dump(document)
    bundle["bodies"].update(extras or {})
    findings, add = collector()
    return inspect_precommit(bundle["bodies"], add), findings


def test_real_precommit_config_has_mutable_revisions_and_activation():
    proof = json.loads((CORPUS / "pre-commit/provenance.json").read_text(encoding="utf-8-sig"))
    for name, digest in proof["files"].items():
        assert hashlib.sha256((CORPUS / "pre-commit" / name).read_bytes()).hexdigest() == digest
    rows, findings = precommit()
    assert rows[0]["valid"] and rows[0]["repositories"] == 4 and len(rows[0]["hooks"]) == 15
    assert not rows[0]["remote_sources_inspected"]
    assert {"precommit-mutable-revision", "precommit-hook-execution"} <= {f["rule"] for f in findings}


@pytest.mark.parametrize("entry", ["python scripts/local.py", "python ../outside.py", "python absent.py"])
def test_local_hook_script_presence_and_boundaries(entry):
    document = parse_yaml_mapping((CORPUS / "pre-commit/.pre-commit-config.yaml").read_text(encoding="utf-8"))[0]
    original = copy.deepcopy(document["repos"][0]["hooks"][0])
    original.update({"name": "Actual-input mutation", "entry": entry, "language": "system"})
    document["repos"] = [{"repo": "local", "hooks": [original]}]
    real = (CORPUS / "inline-script/create-python-mirror.py").read_text(encoding="utf-8")
    rows, findings = precommit(document, {"scripts/local.py": real})
    assert rows[0]["valid"] == (entry == "python scripts/local.py")


def test_additional_hook_dependencies_cannot_hide_unknown_installers():
    document = {"repos": [{"repo": "local", "hooks": [{"id": "check", "name": "Explicit mutation", "language": "system", "entry": "git status", "additional_dependencies": ["packaging==26.2"]}]}]}
    rows, findings = precommit(document)
    assert not rows[0]["valid"] and any(f["rule"] == "precommit-dependency-uninspected" for f in findings)
    document["repos"][0]["hooks"][0]["language"] = "python"
    assert precommit(document)[0][0]["valid"]
    document["repos"][0]["hooks"][0]["additional_dependencies"] = ["packaging>=26.2"]
    assert any(f["rule"] == "precommit-dependency-unpinned" for f in precommit(document)[1])


def test_actual_uv_settings_and_explicit_transport_build_mutations():
    bodies = {"pyproject.toml": (CORPUS / "uv-lock/pyproject.toml").read_text(encoding="utf-8")}
    findings, add = collector()
    rows = inspect_uv_configuration(bodies, add)
    assert rows[0]["valid"] and not findings
    settings = 'no-build = false\nno-build-isolation = true\nrequire-hashes = false\nkeyring-provider = "subprocess"\nallow-insecure-host = ["localhost"]\nindex-url = "http://127.0.0.1/simple"\nindex-strategy = "unsafe-best-match"\n'
    rows = inspect_uv_configuration({"uv.toml": settings}, add)
    assert rows[0]["valid"]
    assert {"uv-build-execution-enabled", "uv-hash-enforcement-disabled", "uv-keyring-subprocess", "uv-tls-verification-relaxed", "uv-cleartext-source", "uv-cross-index-resolution"} <= {f["rule"] for f in findings}


@pytest.mark.parametrize("source", ['no-build = "false"', 'index = {}', 'index-url = "file:///outside"'])
def test_uv_invalid_or_dynamic_source_settings_are_incomplete(source):
    findings, add = collector()
    rows = inspect_uv_configuration({"uv.toml": source}, add)
    assert not rows[0]["valid"] and findings


@pytest.mark.parametrize("pipe", [False, True])
def test_precommit_inline_auth_material_is_not_copied_into_evidence(pipe):
    bundle = inventory(CORPUS / "pre-commit")
    proof = json.loads((CORPUS / "python-lock-artifact/provenance.json").read_text(encoding="utf-8-sig"))
    inert_token = proof["sha256"]  # Recorded public artifact digest, not a usable credential.
    document = {"repos": [{"repo": "local", "hooks": [{"id": "check", "name": "Explicit configuration mutation", "language": "system",
                 "entry": 'curl -H "Authorization: Bearer ' + inert_token + '" http://127.0.0.1/check'}]}]}
    if pipe:
        document["repos"][0]["hooks"][0]["entry"] += " | sh"
    bundle["bodies"][".pre-commit-config.yaml"] = yaml.safe_dump(document, width=10000)
    result = analyze(bundle)
    assert inert_token not in json.dumps(result)
