"""Literal Compose launch-risk and local build-reference inspection."""

import re
import shlex
from pathlib import PurePosixPath

import yaml

from .dockerfiles import SECRET_NAME, pinned_image, inspect_shell_commands
from .yaml_data import parse_yaml_mapping


COMPOSE_BLOCKS = {"compose-config-invalid", "compose-reference-missing", "compose-path-escape", "compose-shell-uninspected",
                  "compose-feature-uninspected", "compose-inspection-limit"}


def compose_name(path):
    return bool(re.fullmatch(r"(?:docker-)?compose(?:\.[\w.-]+)?\.ya?ml", PurePosixPath(path).name.casefold()))


def local_reference(source, target, allow_root=False):
    if not isinstance(target, str) or not target or "\\" in target or ":" in target or target.startswith("/") or "!/" in target or "$" in target:
        raise ValueError("Unsafe or unresolved Compose local reference")
    prefix, separator, relative = source.rpartition("!/")
    parts = list(PurePosixPath(relative if separator else source).parent.parts)
    for part in PurePosixPath(target).parts:
        if part == "..":
            if not parts:
                raise ValueError("Compose reference escapes the bundle")
            parts.pop()
        elif part != ".":
            parts.append(part)
    if not parts and not allow_root:
        raise ValueError("Compose reference has no file destination")
    return (prefix + "!/" if separator else "") + "/".join(parts)


def inspect_compose(path, body, bodies, add):
    result = {"path": path, "services": [], "complete": True}
    dockerfiles, inline = set(), []
    locations = {}
    work = shell_nodes = 0

    def finding(rule, detail, address=(), severity="HIGH", cap=None):
        if rule in COMPOSE_BLOCKS:
            result["complete"] = False
        add(rule, severity, "container-launch", path, locations.get(address, 1), detail=detail,
            include_snippet=False, cap=cap, node="compose", remediation="Review the container's host access, inputs, and execution privileges before launch.")

    def mapping(value):
        if not isinstance(value, dict):
            raise ValueError("Expected Compose mapping")
        return value

    def sequence(value):
        if not isinstance(value, list):
            raise ValueError("Expected Compose list")
        return value

    def boolean(value):
        if value not in {"true", "false"}:
            raise ValueError("Unresolved or malformed Compose boolean")
        return value == "true"

    def reference(value, address, required=True):
        try:
            target = local_reference(path, value)
        except ValueError:
            finding("compose-path-escape", "Compose file reference escapes its bundle or uses unresolved path syntax.", address)
            return None
        if required and target not in bodies:
            finding("compose-reference-missing", "Compose references a required file that was not supplied as inspectable text.", address)
        return target

    def bind(source, target, readonly, address):
        if not isinstance(source, str) or not isinstance(target, str):
            raise ValueError("Invalid Compose mount")
        if "$" in source or "$" in target:
            finding("compose-unresolved-value", "Mount paths use variables that were not expanded.", address)
            return
        normalized = source.replace("\\", "/").casefold()
        if normalized.endswith(("/docker.sock", "/docker_engine")) or target.replace("\\", "/").endswith("/docker.sock"):
            finding("compose-docker-socket", "Container receives a Docker daemon socket; read-only filesystem flags do not restrict socket API operations.", address, cap="admin")
        elif (normalized in {"/", "/proc", "/sys", "/dev", "/etc", "/root", "/home", "/var/run"}
              or normalized.startswith(("/proc/", "/sys/", "/dev/", "/root/", "/home/", "/etc/"))
              and not (readonly and normalized in {"/etc/localtime", "/etc/timezone", "/etc/ssl/certs"})):
            finding("compose-sensitive-host-mount", "Container bind-mounts a sensitive host filesystem location.", address,
                    cap="filesystem.read" if readonly else "filesystem.write")
        else:
            finding("compose-host-bind", "Container bind-mounts a host path.", address, "MEDIUM",
                    "filesystem.read" if readonly else "filesystem.write")

    try:
        document, locations = parse_yaml_mapping(body)
        if any(document.get(key) for key in ("include", "jobs", "models")):
            finding("compose-feature-uninspected", "Compose includes or additional execution models require further inspection.")
        volume_definitions = mapping(document.get("volumes", {}))
        named_binds = {}
        for name, definition in volume_definitions.items():
            if definition == "":
                continue
            mapping(definition)
            options = mapping(definition.get("driver_opts", {}))
            if "bind" in str(options.get("o", "")).split(",") and "device" in options:
                named_binds[name] = (options["device"], "ro" in str(options.get("o", "")).split(","))
            elif definition.get("driver") not in {None, "local"} or options:
                finding("compose-volume-driver", "Named volume delegates storage to a custom driver or external configuration.", ("volumes", name), cap="filesystem.read")

        def container(config, address, depth=0):
            nonlocal work, shell_nodes
            mapping(config)
            work += 1
            if work > 1000 or depth > 8:
                finding("compose-inspection-limit", "Compose workload traversal exceeds its inspection budget.", address)
                return
            for key in ("privileged",):
                if key in config and boolean(config[key]):
                    finding("compose-privileged", "Container or lifecycle command requests privileged execution.", address + (key,), cap="admin")
            for key in ("network_mode", "pid", "ipc", "uts", "cgroup"):
                if key in config:
                    value = config[key]
                    if not isinstance(value, str):
                        raise ValueError("Invalid Compose namespace mode")
                    if value == "host":
                        finding("compose-host-namespace", "Container joins a host namespace.", address + (key,),
                                cap="network" if key == "network_mode" else "admin")
                    elif "$" in value:
                        finding("compose-unresolved-value", "Namespace selection uses values that were not expanded.", address + (key,))
            for key in ("devices", "device_cgroup_rules"):
                if config.get(key):
                    sequence(config[key])
                    finding("compose-host-device", "Container requests device access or device-control rules.", address + (key,), cap="admin")
            for capability in sequence(config.get("cap_add", [])):
                if not isinstance(capability, str):
                    raise ValueError("Invalid Compose capability")
                severity = "HIGH" if capability.removeprefix("CAP_") in {"ALL", "SYS_ADMIN", "SYS_PTRACE", "NET_ADMIN", "SYS_MODULE", "DAC_OVERRIDE", "DAC_READ_SEARCH", "BPF"} else "MEDIUM"
                finding("compose-capability-added", "Container requests additional Linux capabilities.", address + ("cap_add",), severity, "admin")
            for option in sequence(config.get("security_opt", [])):
                if not isinstance(option, str):
                    raise ValueError("Invalid Compose security option")
                if re.search(r"(?:seccomp|apparmor)[:=]unconfined|label[:=]disable", option):
                    finding("compose-isolation-disabled", "Container disables an isolation profile or security label.", address + ("security_opt",), cap="admin")
                elif "$" in option:
                    finding("compose-unresolved-value", "Security options use values that were not expanded.", address + ("security_opt",))
            image = config.get("image")
            if image is not None:
                if not isinstance(image, str) or not image:
                    raise ValueError("Invalid Compose image")
                if not pinned_image(image):
                    finding("compose-image-unpinned", "Service image lacks a SHA-256 digest pin.", address + ("image",), cap="network")
                else:
                    finding("compose-image-source", "Service references an external digest-pinned image.", address + ("image",), "LOW", "network")
            runtime = {}
            def shell_check(script, script_address):
                nonlocal shell_nodes
                def emit(rule, detail, row, severity="HIGH", cap=None):
                    finding("compose-" + rule, detail, script_address, severity, cap)
                shell_nodes += inspect_shell_commands(script, 1, emit, budget=20000 - shell_nodes)
            for key in ("command", "entrypoint"):
                if key in config and config[key] is not None and config[key] != "":
                    value = config[key]
                    values = shlex.split(value) if isinstance(value, str) else sequence(value)
                    if not all(isinstance(item, str) for item in values):
                        raise ValueError("Invalid Compose runtime command")
                    runtime[key] = values
                    if values:
                        finding("compose-runtime-command", "Compose overrides a runtime command or entry point.", address + (key,), "MEDIUM", "process")
                        if len(values) >= 3 and values[0].rsplit("/", 1)[-1] in {"sh", "bash", "dash", "ash"} and values[1] == "-c":
                            shell_check(values[2], address + (key,))
            combined = runtime.get("entrypoint", []) + runtime.get("command", [])
            if len(runtime.get("entrypoint", [])) == 2 and len(combined) >= 3 and combined[0].rsplit("/", 1)[-1] in {"sh", "bash", "dash", "ash"} and combined[1] == "-c":
                shell_check(combined[2], address + ("command",))
            healthcheck = mapping(config.get("healthcheck", {}))
            if "test" in healthcheck:
                test = healthcheck["test"]
                if isinstance(test, str):
                    shell_check(test, address + ("healthcheck", "test"))
                else:
                    sequence(test)
                    if not test or not all(isinstance(value, str) for value in test):
                        raise ValueError("Invalid Compose health command")
                    if test[0] == "CMD-SHELL" and len(test) == 2:
                        shell_check(test[1], address + ("healthcheck", "test"))
                    elif len(test) >= 4 and test[0] == "CMD" and test[1].rsplit("/", 1)[-1] in {"sh", "bash", "dash", "ash"} and test[2] == "-c":
                        shell_check(test[3], address + ("healthcheck", "test"))
                    elif test[0] not in {"CMD", "CMD-SHELL", "NONE"} or test[0] == "CMD-SHELL" and len(test) != 2:
                        raise ValueError("Unsupported Compose health command form")
            if str(config.get("user", "")).split(":", 1)[0].casefold() in {"0", "root"}:
                finding("compose-user-root", "Container or lifecycle command explicitly selects container root identity.", address + ("user",))
            environment = config.get("environment", {})
            if isinstance(environment, list):
                if not all(isinstance(item, str) for item in environment):
                    raise ValueError("Invalid Compose environment list")
                environment = {item.partition("=")[0]: item.partition("=")[2] for item in environment}
            mapping(environment)
            for name, value in environment.items():
                if not isinstance(value, str):
                    raise ValueError("Invalid Compose environment value")
                if SECRET_NAME.search(name) and value and "$" not in value:
                    finding("compose-inline-secret", "Container environment declares a literal secret-like value; value omitted.", address + ("environment",), cap="secrets.read")
                if name in {"NODE_OPTIONS", "LD_PRELOAD", "LD_LIBRARY_PATH", "PYTHONPATH", "PYTHONSTARTUP", "BASH_ENV", "ENV"}:
                    finding("compose-runtime-override", "Container environment can alter module loading or shell startup.", address + ("environment",), cap="process")
                if name in {"NODE_TLS_REJECT_UNAUTHORIZED", "PYTHONHTTPSVERIFY"} and value == "0":
                    finding("compose-tls-verification-disabled", "Container environment disables runtime TLS verification.", address + ("environment",), cap="network")
                if name == "DOCKER_HOST":
                    finding("compose-daemon-endpoint", "Container environment selects a Docker daemon endpoint.", address + ("environment",), cap="admin")
            for index, volume in enumerate(sequence(config.get("volumes", []))):
                volume_address = address + ("volumes", index)
                if isinstance(volume, str):
                    if "$" in volume:
                        finding("compose-unresolved-value", "Volume declaration uses values that were not expanded.", volume_address)
                        continue
                    drive = bool(re.match(r"^[A-Za-z]:[\\/]", volume))
                    pieces = volume[2:].split(":") if drive else volume.split(":")
                    if drive:
                        pieces[0] = volume[:2] + pieces[0]
                    if len(pieces) == 1:
                        continue
                    if len(pieces) not in {2, 3}:
                        raise ValueError("Invalid Compose volume shorthand")
                    source, target = pieces[:2]
                    readonly = len(pieces) == 3 and "ro" in pieces[2].split(",")
                    host_bind = drive or source.startswith(("/", ".", "~", "\\"))
                    if source in named_binds:
                        source, inherited_ro = named_binds[source]
                        readonly = readonly or inherited_ro
                        host_bind = True
                    if host_bind:
                        bind(source, target, readonly, volume_address)
                else:
                    mapping(volume)
                    if volume.get("type") in {"bind", "npipe"}:
                        bind(volume.get("source"), volume.get("target"), boolean(volume.get("read_only", "false")), volume_address)
                    elif volume.get("type") == "volume" and volume.get("source") in named_binds:
                        source, inherited_ro = named_binds[volume["source"]]
                        bind(source, volume.get("target"), inherited_ro or boolean(volume.get("read_only", "false")), volume_address)
                    elif volume.get("type") not in {"volume", "tmpfs"}:
                        finding("compose-feature-uninspected", "Volume declaration uses an unsupported mount type.", volume_address)
            for index, port in enumerate(sequence(config.get("ports", []))):
                local = isinstance(port, str) and (port.startswith("127.0.0.1:") or port.startswith("[::1]:"))
                if isinstance(port, dict):
                    local = port.get("host_ip") in {"127.0.0.1", "::1"}
                elif not isinstance(port, str):
                    raise ValueError("Invalid Compose port declaration")
                if not local:
                    finding("compose-public-port", "Port publishing has no explicit loopback-only host binding.", address + ("ports", index), "MEDIUM", "network")
            env_files = config.get("env_file", [])
            if isinstance(env_files, str):
                env_files = [env_files]
            for index, env_file in enumerate(sequence(env_files)):
                optional = isinstance(env_file, dict) and not boolean(env_file.get("required", "true"))
                value = env_file.get("path") if isinstance(env_file, dict) else env_file
                reference(value, address + ("env_file", index), not optional)
            if config.get("extends") or config.get("provider"):
                finding("compose-feature-uninspected", "Compose delegates or extends service behavior outside the supplied declaration.", address)
            if "build" in config:
                build = {"context": config["build"]} if isinstance(config["build"], str) else mapping(config["build"])
                if build.get("entitlements"):
                    finding("compose-build-entitlement", "Container build requests additional execution entitlements.", address + ("build",), cap="admin")
                if build.get("additional_contexts"):
                    finding("compose-feature-uninspected", "Additional build contexts require inspection beyond this local context reader.", address + ("build",))
                if build.get("ssh") or build.get("secrets"):
                    finding("compose-build-secret-access", "Container build requests SSH agents or build secrets.", address + ("build",), cap="secrets.read")
                try:
                    context = local_reference(path, build.get("context", "."), allow_root=True)
                except ValueError:
                    finding("compose-path-escape", "Build context escapes the supplied bundle or is not literal.", address + ("build",))
                    context = None
                if "dockerfile_inline" in build:
                    if not isinstance(build["dockerfile_inline"], str):
                        raise ValueError("Invalid inline Dockerfile")
                    offset = locations.get(address + ("build", "dockerfile_inline"), 1)
                    physical = body.splitlines()[offset - 1]
                    literal = bool(re.search(r":\s*\|[+-]?(?:\s*#.*)?$", physical))
                    inline.append((build["dockerfile_inline"], offset, literal))
                elif context is not None:
                    try:
                        dockerfile = local_reference((context.rstrip("/") + "/" if context else "") + "__context__", build.get("dockerfile", "Dockerfile"))
                    except ValueError:
                        finding("compose-path-escape", "Build context or Dockerfile reference escapes the supplied bundle or is not literal.", address + ("build",))
                    else:
                        if dockerfile not in bodies:
                            finding("compose-reference-missing", "Compose build references a Dockerfile that was not supplied.", address + ("build",))
                        else:
                            dockerfiles.add(dockerfile)
            for hook in ("post_start", "pre_stop", "pre_start"):
                for index, step in enumerate(sequence(config.get(hook, []))):
                    finding("compose-lifecycle-command", "Compose declares a lifecycle execution step.", address + (hook, index), "MEDIUM", "process")
                    container(step, address + (hook, index), depth + 1)

        services = mapping(document.get("services"))
        if not services:
            raise ValueError("Compose file has no services")
        for name, config in services.items():
            container(config, ("services", name))
            result["services"].append({"name": name, "image_pinned": pinned_image(config.get("image", "")), "build": "build" in config})
    except (ValueError, KeyError, TypeError, RecursionError, yaml.YAMLError):
        finding("compose-config-invalid", "Compose declaration could not be completely inspected as supported YAML structure.")
    return result, dockerfiles, inline
