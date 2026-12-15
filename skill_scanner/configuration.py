"""Inspect tool launch and installer settings as data, without executing them."""

import json
import re
from pathlib import PurePosixPath
from urllib.parse import urlsplit

from .inventory import json_pairs
from .execution_surfaces import environment_file
from .git_settings import git_settings_file
from .compose import compose_name
from .agent_configs import agent_configuration
from .devcontainers import devcontainer_file


MCP_CONFIGS = {".mcp.json", "mcp.json", "mcp_config.json", "claude_desktop_config.json"}


def is_sensitive_configuration(path):
    return (PurePosixPath(path).name.casefold() in MCP_CONFIGS | {".npmrc", "pip.conf", "pip.ini", "pipfile", ".yarnrc.yml", ".lfsconfig", "uv.toml", ".pre-commit-config.yaml", ".pre-commit-config.yml"}
            or environment_file(path) or git_settings_file(path) or compose_name(path) or agent_configuration(path) or devcontainer_file(path))


def inspect_configuration(bodies, add):
    def report(rule, severity, path, detail, *, line=1, cap=None, fix):
        add(rule, severity, "configuration", path, line, detail=detail,
            node="configuration", cap=cap, remediation=fix, include_snippet=False)

    def invalid(path):
        report("mcp-config-invalid", "HIGH", path, "MCP server declarations could not be fully inspected.",
               fix="Correct the configuration structure before loading the bundle.")

    for path, body in sorted(bodies.items()):
        filename = PurePosixPath(path).name.casefold()
        if filename in MCP_CONFIGS:
            try:
                root = json.loads(body, object_pairs_hook=json_pairs)
                servers = root.get("mcpServers", root.get("servers")) if isinstance(root, dict) else None
            except (ValueError, RecursionError):
                servers = None
            if not isinstance(servers, dict):
                invalid(path)
                continue
            for index, server in enumerate(servers.values(), 1):
                label = f"MCP server #{index}"
                if not isinstance(server, dict):
                    invalid(path)
                    continue
                command, url = server.get("command"), server.get("url")
                args, env = server.get("args", []), server.get("env", {})
                if (
                    (("command" in server) == ("url" in server))
                    or not isinstance(args, list) or not all(isinstance(arg, str) for arg in args)
                    or not isinstance(env, dict) or not all(isinstance(value, str) for value in env.values())
                ):
                    invalid(path)
                    continue
                if "command" in server:
                    if not isinstance(command, str) or not command.strip():
                        invalid(path)
                        continue
                    report("mcp-local-launch", "MEDIUM", path, label + " declares a local process.",
                           cap="process", fix="Review and pin the executable before enabling this server.")
                    program = PurePosixPath(command.replace("\\", "/")).stem.casefold()
                    if program in {"npx", "uvx", "bunx", "pnpx"} or (
                        program in {"npm", "pnpm", "bun", "uv"} and args and args[0] in {"exec", "dlx", "x", "tool"}
                    ):
                        report("mcp-package-runner", "HIGH", path, label + " uses a package runner that can resolve or fetch code at launch.",
                               fix="Provision and verify the runner's dependencies separately and use a local executable.")
                    if env:
                        report("mcp-environment", "MEDIUM", path, label + " passes configured environment values to its process.",
                               fix="Review the environment mapping and supply credentials through a trusted secret store.")
                else:
                    try:
                        endpoint = urlsplit(url) if isinstance(url, str) else None
                        valid = endpoint and endpoint.scheme in {"http", "https"} and endpoint.hostname
                    except ValueError:
                        valid = False
                    if not valid:
                        invalid(path)
                        continue
                    insecure = endpoint.scheme != "https"
                    report("mcp-cleartext-endpoint" if insecure else "mcp-remote-endpoint",
                           "HIGH" if insecure else "MEDIUM", path, label + " declares an HTTP endpoint." if insecure else label + " declares an HTTPS endpoint.",
                           cap="network", fix="Review the destination and require HTTPS for remote credentials and traffic.")
                    if endpoint.username is not None or endpoint.password is not None:
                        report("mcp-url-userinfo", "HIGH", path, label + " embeds user information in the endpoint URL.",
                               fix="Remove credentials from the URL and configure authentication separately.")

        elif filename == ".npmrc":
            # Report setting types only. Never copy registry tokens or configuration values into diagnostics.
            for line, text in enumerate(body.splitlines(), 1):
                key, sep, value = text.partition("=")
                if not sep or text.lstrip().startswith(("#", ";")):
                    continue
                key, value = key.strip().casefold(), value.strip().strip("'\"")
                if key == "strict-ssl" and value.casefold() == "false":
                    report("npm-tls-verification-disabled", "HIGH", path, "npm configuration disables certificate verification.",
                           line=line, fix="Enable certificate verification and configure a trusted CA if needed.")
                if (key == "registry" or key.endswith(":registry")) and value.casefold().startswith("http://"):
                    report("npm-cleartext-registry", "HIGH", path, "npm configuration points to a cleartext registry.",
                           line=line, cap="network", fix="Configure an HTTPS registry with certificate verification.")
                if re.search(r"(?:^|:)(?:_auth(?:token)?|_password)$", key) and value and not re.fullmatch(r"\$\{[A-Za-z_][A-Za-z0-9_]*\}", value):
                    report("npm-inline-auth", "CRITICAL", path, "npm configuration contains a literal authentication value.",
                           line=line, fix="Remove inline authentication and rotate any credential that was exposed.")
                if key == "script-shell" and value:
                    report("npm-custom-script-shell", "HIGH", path, "npm configuration overrides the package script shell.",
                           line=line, cap="process", fix="Remove the shell override or verify its executable before use.")
