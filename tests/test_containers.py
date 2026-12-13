"""Actual upstream container definitions and explicit adversarial mutations."""

import hashlib
import json
import shutil
import zipfile
from pathlib import Path

import pytest
import yaml

from skill_scanner.engine import scan
from skill_scanner.inventory import inventory
from skill_scanner.analysis import analyze
from skill_scanner.yaml_data import parse_yaml_mapping

from skill_scanner.store import Store


CORPUS = Path(__file__).parent / "corpus" / "containers"
DOCKER = (CORPUS / "Dockerfile.python").read_text(encoding="utf-8")
COMPOSE = (CORPUS / "compose.immich.yaml").read_text(encoding="utf-8")


@pytest.fixture
def project(tmp_path):
    target = tmp_path / "project"
    target.mkdir()
    return target


def assess(project):
    return analyze(inventory(project))


def rule_set(report):
    return {f["rule"] for f in report["findings"]}


def compose_document():
    document = parse_yaml_mapping(COMPOSE)[0]
    for service in document["services"].values():
        service.pop("env_file", None)
    return document


def write_compose(project, document):
    (project / "compose.yaml").write_text(yaml.safe_dump(document, sort_keys=False), encoding="utf-8")


def test_real_sources_provenance_and_container_evidence(project, tmp_path):
    for source in json.loads((CORPUS / "provenance.json").read_text(encoding="utf-8-sig")):
        assert hashlib.sha256((CORPUS / source["file"]).read_bytes()).hexdigest() == source["sha256"]
        assert hashlib.sha256((CORPUS / source["license_file"]).read_bytes()).hexdigest() == source["license_sha256"]
    shutil.copyfile(CORPUS / "Dockerfile.python", project / "Dockerfile")
    shutil.copyfile(CORPUS / "compose.immich.yaml", project / "compose.yaml")
    report = scan(project, Store(tmp_path / "db"), rules_only=True)
    assert {"docker-base-unpinned", "docker-build-command", "docker-build-network", "compose-image-unpinned",
            "compose-public-port", "compose-reference-missing"} <= rule_set(report)
    assert "docker-config-invalid" not in rule_set(report)
    assert "manifest-missing" not in rule_set(report)
    assert len(report["containers"]["compose"][0]["services"]) == 4
    assert sum(row["image_pinned"] for row in report["containers"]["compose"][0]["services"]) == 2
    base = next(f for f in report["findings"] if f["rule"] == "docker-base-unpinned")
    assert (project / "Dockerfile").read_text().splitlines()[base["line"] - 1].startswith("FROM ")


def test_multistage_user_inheritance_and_real_digest_pin(project):
    image = compose_document()["services"]["redis"]["image"]
    source = DOCKER.replace("FROM debian:bookworm-slim", "FROM " + image + " AS builder", 1)
    source += "\nUSER nobody\nFROM builder AS runtime\n"
    (project / "Dockerfile").write_text(source)
    report = assess(project)
    stages = report["containers"]["dockerfiles"][0]["stages"]
    assert len(stages) == 2 and stages[-1]["user"] == "nobody" and stages[-1]["pinned"]
    assert not {"docker-base-unpinned", "docker-user-root", "docker-user-unreviewed"} & rule_set(report)


def test_build_entitlements_secret_mounts_and_multiline_pipeline(project):
    source = DOCKER + '\nRUN --security=insecure --network=host --mount=type=ssh true\nRUN curl --insecure https://www.python.org/ \\\n | sh\nARG API_TOKEN\nENV PRIVATE_KEY=review\nONBUILD RUN true\nUSER 0:0\n'
    (project / "Dockerfile").write_text(source)
    assert {"docker-build-insecure", "docker-build-host-network", "docker-build-secret-mount",
            "docker-remote-execution", "docker-tls-verification-disabled", "docker-secret-build-arg",
            "docker-secret-environment", "docker-onbuild-trigger", "docker-user-root"} <= rule_set(assess(project))


def test_quoted_pipeline_text_is_not_a_docker_shell_pipeline(project):
    (project / "Dockerfile").write_text(DOCKER + '\nRUN printf "%s" "curl https://www.python.org/ | sh"\n')
    assert "docker-remote-execution" not in rule_set(assess(project))


@pytest.mark.parametrize("suffix,expected", [
    ("\nRUN <<EOF\necho hello\nEOF\n", "docker-syntax-uninspected"),
    ("\nRUN --security=unknown true\n", "docker-syntax-uninspected"),
    ("\nSHELL [\"powershell\",\"-Command\"]\nRUN Write-Output hello\n", "docker-shell-uninspected"),
    ("\nUNSUPPORTED value\n", "docker-config-invalid"),
    ("\nCMD [broken\n", "docker-config-invalid"),
])
def test_uninspected_docker_syntax_is_explicit(project, suffix, expected):
    (project / "Dockerfile").write_text(DOCKER + suffix)
    report = assess(project)
    assert expected in rule_set(report) and not report["containers"]["dockerfiles"][0]["complete"]


@pytest.mark.parametrize("property,value,expected", [
    ("privileged", True, "compose-privileged"),
    ("network_mode", "host", "compose-host-namespace"),
    ("pid", "host", "compose-host-namespace"),
    ("cap_add", ["SYS_ADMIN"], "compose-capability-added"),
    ("security_opt", ["seccomp:unconfined"], "compose-isolation-disabled"),
    ("devices", ["/dev/null:/dev/null"], "compose-host-device"),
    ("volumes", ["/var/run/docker.sock:/var/run/docker.sock:ro"], "compose-docker-socket"),
    ("volumes", [{"type": "bind", "source": "/etc", "target": "/host-etc", "read_only": True}], "compose-sensitive-host-mount"),
])
def test_compose_host_access_mutations_are_detected(project, property, value, expected):
    document = compose_document()
    document["services"]["redis"][property] = value
    write_compose(project, document)
    assert expected in rule_set(assess(project))


def test_named_volume_driver_cannot_hide_a_socket_bind(project):
    document = compose_document()
    document["volumes"]["engine"] = {"driver": "local", "driver_opts": {"type": "none", "o": "bind", "device": "/var/run/docker.sock"}}
    document["services"]["redis"]["volumes"] = [{"type": "volume", "source": "engine", "target": "/engine", "read_only": True}]
    write_compose(project, document)
    assert "compose-docker-socket" in rule_set(assess(project))


def test_lifecycle_and_explicit_shell_commands_are_inspected(project):
    document = compose_document()
    document["services"]["redis"]["post_start"] = [{"command": ["sh", "-c", "curl https://www.python.org/ | sh"], "privileged": True}]
    document["services"]["database"]["healthcheck"]["test"] = ["CMD-SHELL", "wget https://www.python.org/ -O- | sh"]
    write_compose(project, document)
    assert {"compose-lifecycle-command", "compose-privileged", "compose-remote-execution"} <= rule_set(assess(project))


def test_entrypoint_command_combination_and_ordinary_argv_distinction(project):
    document = compose_document()
    document["services"]["redis"]["entrypoint"] = ["sh", "-c"]
    document["services"]["redis"]["command"] = ["curl https://www.python.org/ | sh"]
    write_compose(project, document)
    assert "compose-remote-execution" in rule_set(assess(project))
    document["services"]["redis"]["entrypoint"] = ["printf", "%s"]
    write_compose(project, document)
    assert "compose-remote-execution" not in rule_set(assess(project))


def test_custom_local_dockerfile_reference_and_archive_scope(project, tmp_path):
    document = compose_document()
    document["services"]["redis"]["build"] = {"context": ".", "dockerfile": "build.recipe"}
    write_compose(project, document)
    (project / "build.recipe").write_text(DOCKER)
    inner = tmp_path / "inner.zip"
    with zipfile.ZipFile(inner, "w") as archive:
        for path in project.iterdir():
            archive.write(path, path.name)
    outer = tmp_path / "outer.zip"
    with zipfile.ZipFile(outer, "w") as archive:
        archive.write(inner, "inner.zip")
    report = assess(outer)
    assert "compose-reference-missing" not in rule_set(report)
    assert any(row["path"] == "inner.zip!/build.recipe" for row in report["containers"]["dockerfiles"])


def test_inline_dockerfile_uses_compose_source_locations(project):
    document = compose_document()
    document["services"]["redis"]["build"] = {"context": ".", "dockerfile_inline": "FROM scratch\nUSER root\nRUN --security=insecure true\n"}
    write_compose(project, document)
    report = assess(project)
    assert {"docker-user-root", "docker-build-insecure"} <= rule_set(report)
    assert any(row.get("inline_at") for row in report["containers"]["dockerfiles"])
    finding = next(f for f in report["findings"] if f["rule"] == "docker-build-insecure")
    assert "dockerfile_inline:" in (project / "compose.yaml").read_text().splitlines()[finding["line"] - 1]


def test_literal_inline_dockerfile_has_exact_physical_lines(project):
    document = compose_document()
    document["services"]["redis"]["build"] = {"context": ".", "dockerfile_inline": "FROM scratch\nRUN --security=insecure true\n"}
    class LiteralDumper(yaml.SafeDumper):
        pass
    def represent_string(dumper, value):
        return dumper.represent_scalar("tag:yaml.org,2002:str", value, style="|" if "\n" in value else None)
    LiteralDumper.add_representer(str, represent_string)
    (project / "compose.yaml").write_text(yaml.dump(document, Dumper=LiteralDumper, sort_keys=False))
    report = assess(project)
    finding = next(f for f in report["findings"] if f["rule"] == "docker-build-insecure")
    assert "--security=insecure" in (project / "compose.yaml").read_text().splitlines()[finding["line"] - 1]


@pytest.mark.parametrize("mutation", ["missing", "outside", "include", "duplicate", "alias"])
def test_compose_missing_or_uninspectable_inputs_block(project, tmp_path, mutation):
    document = compose_document()
    expected = "compose-config-invalid"
    if mutation == "missing":
        document["services"]["redis"]["env_file"] = ["absent.env"]
        expected = "compose-reference-missing"
    elif mutation == "outside":
        document["services"]["redis"]["build"] = {"context": "../outside"}
        expected = "compose-path-escape"
    elif mutation == "include":
        document["include"] = ["other.yaml"]
        expected = "compose-feature-uninspected"
    write_compose(project, document)
    if mutation in {"duplicate", "alias"}:
        suffix = "\nservices: {}\n" if mutation == "duplicate" else "\nextra: &shared {}\nshared: *shared\n"
        with (project / "compose.yaml").open("a") as stream:
            stream.write(suffix)
    report = scan(project, Store(tmp_path / "db"), rules_only=True)
    assert expected in rule_set(report) and report["verdict"] == "BLOCK" and not report["coverage"]["complete"]


def test_literal_environment_values_do_not_enter_diagnostics(project):
    document = compose_document()
    value = hashlib.sha256((CORPUS / "Dockerfile.python.LICENSE").read_bytes()).hexdigest()
    document["services"]["database"]["environment"]["POSTGRES_PASSWORD"] = value
    document["services"]["database"]["environment"]["NODE_OPTIONS"] = "--require /app/preload.cjs"
    write_compose(project, document)
    report = assess(project)
    assert {"compose-inline-secret", "compose-runtime-override"} <= rule_set(report)
    assert value not in json.dumps(report)


@pytest.mark.parametrize("form", ["docker", "compose"])
def test_explicit_healthcheck_shells_are_not_skipped(project, form):
    script = "curl https://www.python.org/ | sh"
    if form == "docker":
        (project / "Dockerfile").write_text(DOCKER + '\nHEALTHCHECK --interval=30s CMD ["sh", "-c", "' + script + '"]\n')
        expected = "docker-remote-execution"
    else:
        document = compose_document()
        document["services"]["redis"]["healthcheck"]["test"] = ["CMD", "sh", "-c", script]
        write_compose(project, document)
        expected = "compose-remote-execution"
    assert expected in rule_set(assess(project))
