"""Bounded Dockerfile declaration and POSIX build-command inspection."""

import json
import re
import shlex
from pathlib import PurePosixPath

from tree_sitter import Language, Parser
import tree_sitter_bash


DOCKER_BLOCKS = {"docker-config-invalid", "docker-syntax-uninspected", "docker-shell-uninspected",
                 "docker-inspection-limit"}
INSTRUCTIONS = {"FROM", "ARG", "RUN", "CMD", "ENTRYPOINT", "ENV", "LABEL", "ADD", "COPY",
                "EXPOSE", "USER", "WORKDIR", "VOLUME", "SHELL", "STOPSIGNAL", "HEALTHCHECK", "ONBUILD", "MAINTAINER"}
SECRET_NAME = re.compile(r"(?:^|_)(?:password|passwd|secret|token|api_key|private_key|access_key)(?:_|$)", re.I)


def dockerfile_name(path):
    name = PurePosixPath(path).name.casefold()
    return (name in {"dockerfile", "containerfile"} or
            name.startswith(("dockerfile.", "containerfile.")) and not name.endswith((".md", ".txt", ".license")) or
            name.endswith((".dockerfile", ".containerfile")))


def pinned_image(value):
    return bool(re.fullmatch(r"[^\s$]+@sha256:[0-9a-fA-F]{64}", value))


def docker_lines(body):
    pending, start, escape, directives = "", 1, "\\", True
    seen = set()
    for number, physical in enumerate(body.splitlines(), 1):
        text = physical.strip()
        if text.startswith("#"):
            directive = re.fullmatch(r"#\s*(escape|syntax|check)\s*=\s*(.*)", text, re.I)
            if directive and directives:
                key, value = directive[1].casefold(), directive[2]
                if key in seen:
                    raise ValueError("Duplicate Docker parser directive")
                seen.add(key)
                if key == "escape":
                    if value not in {"\\", "`"}:
                        raise ValueError("Unsupported Docker escape character")
                    escape = value
                yield number, "DIRECTIVE", key + "=" + value
            else:
                directives = False
            continue
        if not text:
            directives = False
            continue
        directives = False
        if not pending:
            start = number
        trailing = len(text) - len(text.rstrip(escape))
        pending += text[:-1] if trailing % 2 else text
        if len(pending) > 262144:
            raise ValueError("Docker instruction exceeds inspection bounds")
        if trailing % 2:
            continue
        match = re.fullmatch(r"([A-Za-z]+)\s+(.+)", pending, re.S)
        if not match or match[1].upper() not in INSTRUCTIONS:
            raise ValueError("Malformed or unsupported Docker instruction")
        yield start, match[1].upper(), match[2]
        pending = ""
    if pending:
        raise ValueError("Unterminated Docker instruction")


def leading_flags(argument):
    flags = []
    while argument.startswith("--"):
        match = re.match(r"--([a-z][a-z-]*)(?:=([^\s]+))?\s+", argument)
        if not match:
            raise ValueError("Unsupported Docker instruction option syntax")
        if match[2] is None and match[1] not in {"link", "parents", "keep-git-dir"}:
            raise ValueError("Docker option requires a value")
        flags.append((match[1], match[2] or "true"))
        argument = argument[match.end():].lstrip()
    return flags, argument


def inspect_shell_commands(source, line, finding, budget=20000):
    if len(source) > 262144:
        finding("shell-uninspected", "Container shell command exceeds the source-length inspection bound.", line)
        return 0
    tree = Parser(Language(tree_sitter_bash.language())).parse(source.encode())
    if tree.root_node.has_error:
        finding("shell-uninspected", "Container shell command could not be completely parsed.", line)
        return 0
    stack, nodes = [tree.root_node], 0
    while stack:
        node = stack.pop()
        nodes += 1
        if nodes > budget:
            finding("inspection-limit", "Container command tree exceeded its node budget.", line)
            break
        if node.type == "pipeline":
            text = node.text.decode(errors="replace")
            if re.search(r"\b(?:curl|wget)\b[\s\S]*\|\s*(?:bash|sh)\b", text):
                finding("remote-execution", "Downloaded content is piped into a container shell.", line, "CRITICAL", "process")
        if node.type == "command":
            name_node = node.child_by_field_name("name")
            executable = name_node.text.decode(errors="replace") if name_node else ""
            name = executable.rsplit("/", 1)[-1]
            text = node.text.decode(errors="replace")
            if name in {"curl", "wget", "git", "apt", "apt-get", "apk", "pip", "pip3", "npm", "pnpm"}:
                finding("command-network", "Container command invokes a network or package-management tool.", line, "MEDIUM", "network")
            if ((name == "curl" and re.search(r"(?:^|\s)(?:--insecure|-k)(?:\s|$)", text))
                    or (name == "wget" and "--no-check-certificate" in text)
                    or (name in {"pip", "pip3"} and "--trusted-host" in text)):
                finding("tls-verification-disabled", "Container command relaxes transport certificate verification.", line, cap="network")
        stack.extend(reversed(node.children))
    return nodes


def inspect_dockerfile(path, body, add):
    stages, commands = [], []
    aliases = {}
    complete = True
    instruction_count = nodes = 0
    shell = "sh"

    def finding(rule, detail, line=1, severity="HIGH", cap=None):
        nonlocal complete
        if rule in DOCKER_BLOCKS:
            complete = False
        add(rule, severity, "container-build", path, line, detail=detail, include_snippet=False,
            cap=cap, node="docker-instruction", remediation="Review the container build inputs and privileges before building this bundle.")

    def shell_commands(source, line):
        nonlocal nodes
        if shell not in {"sh", "bash", "dash", "ash"}:
            finding("docker-shell-uninspected", "Dockerfile selects a shell outside the POSIX inspection subset.", line)
            return
        def emit(rule, detail, row, severity="HIGH", cap=None):
            finding("docker-" + ("build-network" if rule == "command-network" else rule), detail, row, severity, cap)
        nodes += inspect_shell_commands(source, line, emit, budget=20000 - nodes)

    try:
        for line, instruction, argument in docker_lines(body):
            instruction_count += 1
            if instruction_count > 2000:
                finding("docker-inspection-limit", "Dockerfile exceeds its 2,000-instruction budget.", line)
                break
            if instruction == "DIRECTIVE":
                key, _, value = argument.partition("=")
                if key == "syntax":
                    if not value.startswith("docker/dockerfile:") and not value.startswith("docker/dockerfile@"):
                        finding("docker-syntax-uninspected", "Custom Dockerfile frontend semantics are outside this inspector.", line)
                    if not pinned_image(value):
                        finding("docker-frontend-unpinned", "Dockerfile frontend is not pinned to a SHA-256 digest.", line, cap="network")
                continue
            if instruction == "ARG":
                name = argument.partition("=")[0].strip()
                if SECRET_NAME.search(name):
                    finding("docker-secret-build-arg", "Build arguments declare secret-like input that may enter build metadata or layers.", line, cap="secrets.read")
                continue
            if instruction == "FROM":
                flags, value = leading_flags(argument)
                if any(key != "platform" for key, _ in flags):
                    finding("docker-syntax-uninspected", "FROM contains an unsupported build option.", line)
                tokens = shlex.split(value)
                if len(tokens) not in {1, 3} or len(tokens) == 3 and tokens[1].casefold() != "as":
                    raise ValueError("Invalid Docker base declaration")
                image = tokens[0]
                prior = aliases.get(image.casefold())
                stage = {"line": line, "name": tokens[2] if len(tokens) == 3 else str(len(stages)),
                         "source": "stage" if prior is not None else "scratch" if image == "scratch" else "external",
                         "pinned": prior["pinned"] if prior is not None else image == "scratch" or pinned_image(image),
                         "user": prior["user"] if prior is not None else None,
                         "shell": prior["shell"] if prior is not None else "sh"}
                if stage["source"] == "external" and not stage["pinned"]:
                    finding("docker-base-unpinned", "Build stage uses an external base image without a SHA-256 digest pin.", line, cap="network")
                elif stage["source"] == "external":
                    finding("docker-base-source", "Build stage references an external digest-pinned base image.", line, "LOW", "network")
                if "$" in image:
                    finding("docker-unresolved-value", "Base image uses variables that were not expanded.", line)
                if stage["name"].casefold() in aliases:
                    raise ValueError("Duplicate Docker build-stage name")
                stages.append(stage)
                aliases[stage["name"].casefold()] = stage
                shell = stage["shell"]
                continue
            if not stages:
                raise ValueError("Docker instruction precedes FROM")
            if instruction == "HEALTHCHECK":
                if argument.upper() == "NONE":
                    continue
                health_flags, health_command = leading_flags(argument)
                if any(key not in {"interval", "timeout", "start-period", "start-interval", "retries"} for key, _ in health_flags) or not health_command.upper().startswith("CMD "):
                    raise ValueError("Unsupported Docker health-check declaration")
                argument = health_command[4:].lstrip()
            if "<<" in argument and instruction in {"RUN", "COPY", "ADD"}:
                finding("docker-syntax-uninspected", "Docker heredoc syntax requires additional inspection.", line)
                break
            if instruction == "USER":
                if "$" in argument:
                    finding("docker-unresolved-value", "Container user uses a value that was not expanded.", line)
                    stages[-1]["user"] = None
                elif not re.fullmatch(r"[A-Za-z0-9_.-]+(?::[A-Za-z0-9_.-]+)?", argument):
                    raise ValueError("Unsupported Docker user declaration")
                else:
                    stages[-1]["user"] = argument
            elif instruction == "ENV":
                tokens = shlex.split(argument)
                names = [token.partition("=")[0] for token in tokens] if "=" in tokens[0] else tokens[:1]
                if any(SECRET_NAME.search(name) for name in names):
                    finding("docker-secret-environment", "Image environment declares secret-like values that persist in image configuration.", line, cap="secrets.read")
            elif instruction == "SHELL":
                value = json.loads(argument)
                if not isinstance(value, list) or not value or not all(isinstance(item, str) for item in value):
                    raise ValueError("Invalid Docker shell declaration")
                shell = value[0].rsplit("/", 1)[-1]
                stages[-1]["shell"] = shell
            elif instruction in {"RUN", "CMD", "ENTRYPOINT", "HEALTHCHECK"}:
                flags, source = leading_flags(argument) if instruction == "RUN" else ([], argument)
                for key, value in flags:
                    if key == "security" and value == "insecure":
                        finding("docker-build-insecure", "Build instruction requests an insecure execution entitlement.", line, cap="admin")
                    elif key == "network" and value == "host":
                        finding("docker-build-host-network", "Build instruction requests the host network namespace.", line, cap="network")
                    elif key == "mount":
                        options = dict(field.split("=", 1) if "=" in field else (field, "true") for field in value.split(","))
                        if options.get("type", "bind") in {"secret", "ssh"}:
                            finding("docker-build-secret-mount", "Build instruction requests a secret file or SSH-agent mount.", line, cap="secrets.read")
                        elif options.get("type", "bind") not in {"bind", "cache", "tmpfs"}:
                            finding("docker-syntax-uninspected", "Build mount uses an unsupported type.", line)
                        if "from" in options and options["from"].casefold() not in aliases and not options["from"].isdigit() and not pinned_image(options["from"]):
                            finding("docker-copy-source-unpinned", "Build mount references an external source image without a SHA-256 pin.", line, cap="network")
                    elif key == "device":
                        finding("docker-build-device", "Build instruction requests host-device access.", line, cap="admin")
                    elif key not in {"network", "security"}:
                        finding("docker-syntax-uninspected", "RUN contains an unsupported build option.", line)
                    elif key == "network" and value not in {"host", "none", "default"} or key == "security" and value not in {"insecure", "sandbox"}:
                        finding("docker-syntax-uninspected", "RUN contains an unresolved or unsupported entitlement value.", line)
                commands.append({"instruction": instruction, "line": line, "form": "exec" if source.startswith("[") else "shell"})
                if source.startswith("["):
                    values = json.loads(source)
                    if not isinstance(values, list) or not all(isinstance(item, str) for item in values) or instruction in {"RUN", "HEALTHCHECK"} and not values:
                        raise ValueError("Invalid Docker exec command")
                    if values:
                        finding("docker-build-command" if instruction == "RUN" else "docker-runtime-command",
                                "Dockerfile declares a build command." if instruction == "RUN" else "Dockerfile declares a runtime command.", line, "MEDIUM", "process")
                        if len(values) >= 3 and values[0].rsplit("/", 1)[-1] in {"sh", "bash", "dash", "ash"} and values[1] == "-c":
                            shell_commands(values[2], line)
                        elif values[0].rsplit("/", 1)[-1] in {"curl", "wget", "git", "pip", "pip3", "npm", "pnpm", "apk", "apt", "apt-get"}:
                            shell_commands(shlex.join(values), line)
                else:
                    finding("docker-build-command" if instruction == "RUN" else "docker-shell-entrypoint",
                            "Dockerfile declares a build shell command." if instruction == "RUN" else "Runtime command uses shell-form expansion.", line, "MEDIUM", "process")
                    shell_commands(source, line)
            elif instruction in {"COPY", "ADD"}:
                flags, source = leading_flags(argument)
                options = dict(flags)
                if any(key not in {"from", "chown", "chmod", "link", "parents", "exclude", "checksum", "keep-git-dir"} for key, _ in flags):
                    finding("docker-syntax-uninspected", "File-copy instruction has an unsupported build option.", line)
                values = json.loads(source) if source.startswith("[") else shlex.split(source)
                if not isinstance(values, list) or len(values) < 2 or not all(isinstance(value, str) for value in values):
                    raise ValueError("Invalid Docker file-copy declaration")
                for value in values[:-1]:
                    if instruction == "ADD" and re.match(r"(?:https?://|git@|ssh://)", value):
                        checksum = options.get("checksum", "")
                        if not re.fullmatch(r"sha256:[0-9a-fA-F]{64}", checksum):
                            finding("docker-remote-add-unpinned", "Remote ADD input lacks a supported SHA-256 checksum pin.", line, cap="network")
                        elif value.startswith("http://"):
                            finding("docker-cleartext-add", "Remote ADD retrieves data over cleartext HTTP.", line, cap="network")
                    elif ".." in PurePosixPath(value).parts:
                        finding("docker-context-normalization", "Copy source contains parent components that Docker normalizes within its build context.", line, "MEDIUM")
                from_stage = "from" in options and (options["from"].casefold() in aliases or options["from"].isdigit() and int(options["from"]) < len(stages))
                if "from" in options and not from_stage and not pinned_image(options["from"]):
                    finding("docker-copy-source-unpinned", "COPY uses an external source image without a SHA-256 pin.", line, cap="network")
            elif instruction == "ONBUILD":
                finding("docker-onbuild-trigger", "Image declares a deferred build instruction for downstream consumers.", line, cap="process")
        if not stages:
            raise ValueError("Dockerfile has no build stage")
        final = stages[-1]
        if final["user"] is None:
            finding("docker-user-unreviewed", "Final stage has no resolved USER declaration; inherited image settings require review.", final["line"], "MEDIUM")
        elif final["user"].split(":", 1)[0].casefold() in {"root", "0"}:
            finding("docker-user-root", "Final stage explicitly runs with container root identity.", final["line"])
    except (ValueError, KeyError, TypeError, IndexError):
        finding("docker-config-invalid", "Dockerfile could not be completely inspected as supported declaration syntax.")
    return {"path": path, "stages": stages, "commands": commands, "instructions": instruction_count, "complete": complete}
