"""Agent lifecycle hooks and Codex process/policy configuration, inspected as data."""
import json
import math
import re
import tomllib
from pathlib import PurePosixPath
from urllib.parse import urlsplit

from .inventory import json_pairs
from .requirements import include_path

AGENT_CONFIG_BLOCKS = {"agent-config-invalid", "agent-hook-uninspected", "agent-hook-target-missing",
                       "agent-hook-path-escape", "agent-config-limit"}


def agent_configuration(path):
    relative = path.rsplit("!/", 1)[-1]
    return (relative.endswith((".claude/settings.json", ".claude/settings.local.json", "hooks/hooks.json", ".codex/config.toml"))
            or relative in {"hooks.json", "config.toml"})


def inspect_agent_configs(bundle, add, manifests=None):
    bodies, summaries, processed, active = bundle["bodies"], [], set(), set()

    def report(rule, path, detail, severity="HIGH", cap=None):
        add(rule, severity, "agent-configuration", path, detail=detail, include_snippet=False,
            cap=cap, node="agent-configuration", remediation="Review the declared execution and permission settings before loading this agent bundle.")

    def mapping(value):
        if not isinstance(value, dict):
            raise ValueError("Invalid agent configuration object")
        return value

    def strings(value):
        if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
            raise ValueError("Invalid agent configuration string list")
        return value

    def base(path):
        for marker in (".claude/", ".codex/", ".claude-plugin/"):
            if marker in path:
                return path.rsplit(marker, 1)[0]
        if path.endswith("hooks/hooks.json"):
            return path[:-len("hooks/hooks.json")]
        return path.rsplit("/", 1)[0] + "/" if "/" in path else ""

    def local_target(path, root, value):
        target = include_path(root + "__agent_root__", value)
        if not target.startswith(root):
            raise ValueError("Agent target leaves root")
        return target

    def validate_policy(path, document):
        if document.get("approval_policy") == "never":
            report("agent-approval-disabled", path, "Agent configuration disables interactive approval requests.")
        if document.get("sandbox_mode") == "danger-full-access":
            report("agent-isolation-disabled", path, "Agent configuration requests unrestricted filesystem/process access.", cap="filesystem.write")
        workspace = mapping(document.get("sandbox_workspace_write", {}))
        if workspace.get("network_access") is True:
            report("agent-network-enabled", path, "Agent workspace settings explicitly permit network access.", cap="network")
        for root in strings(workspace.get("writable_roots", [])):
            if root:
                report("agent-additional-write-root", path, "Agent settings expand writable filesystem locations.", cap="filesystem.write")
        permissions = mapping(document.get("permissions", {}))
        if permissions.get("defaultMode") == "bypassPermissions":
            report("agent-approval-disabled", path, "Agent settings request permission bypass mode.")
        for permission in strings(permissions.get("allow", [])):
            if permission in {"*", "Bash", "Bash(*)", "Bash(:*)", "PowerShell(*)", "mcp__*"}:
                report("agent-broad-tool-grant", path, "Agent settings allow a broad shell or tool permission pattern.", cap="process")
        sandbox = mapping(document.get("sandbox", {}))
        if sandbox.get("enabled") is False:
            report("agent-isolation-disabled", path, "Agent settings explicitly disable command isolation.")
        if document.get("enableAllProjectMcpServers") is True:
            report("agent-auto-enable-mcp", path, "Agent settings automatically enable project-provided MCP servers.", cap="process")
        if "notify" in document:
            notify = strings(document["notify"])
            if not notify or not notify[0]:
                raise ValueError("Invalid notification command")
            report("agent-notification-command", path, "Agent notifications invoke a configured executable.", cap="process")
        for server in mapping(document.get("mcp_servers", {})).values():
            mapping(server)
            if "enabled" in server and not isinstance(server["enabled"], bool):
                raise ValueError("Invalid MCP enable flag")
            if ("command" in server) == ("url" in server):
                raise ValueError("MCP transport must be unambiguous")
            if "command" in server:
                if not isinstance(server["command"], str) or not server["command"].strip():
                    raise ValueError("Invalid MCP command")
                strings(server.get("args", []))
                if not all(isinstance(v, str) for v in mapping(server.get("env", {})).values()):
                    raise ValueError("Invalid MCP environment")
                strings(server.get("env_vars", []))
                report("agent-mcp-process", path, "Codex MCP settings declare a local process transport.", cap="process")
                program = PurePosixPath(server["command"].replace("\\", "/")).stem.casefold()
                if program in {"npx", "uvx", "pnpx", "bunx"} or program in {"npm", "pnpm", "uv", "bun"} and (server.get("args") or [None])[0] in {"exec", "dlx", "tool", "x"}:
                    report("agent-mcp-package-runner", path, "MCP launch can fetch or resolve package code at startup.", cap="network")
            else:
                endpoint = urlsplit(server["url"])
                if endpoint.scheme not in {"http", "https"} or not endpoint.hostname:
                    raise ValueError("Invalid MCP endpoint")
                report("agent-mcp-endpoint", path, "Codex MCP settings declare a remote HTTP transport.", cap="network")
                if endpoint.scheme == "http":
                    report("agent-mcp-cleartext", path, "MCP endpoint uses cleartext HTTP.")
                headers = mapping(server.get("http_headers", {}))
                if not all(isinstance(v, str) for v in headers.values()):
                    raise ValueError("Invalid MCP header mapping")
                if headers:
                    report("agent-mcp-inline-headers", path, "MCP configuration supplies literal header values; review credential handling.", cap="secrets.read")
                if server.get("bearer_token_env_var") or server.get("env_http_headers"):
                    report("agent-mcp-environment-auth", path, "MCP authentication reads values from the process environment.", "MEDIUM", "secrets.read")

    def inspect(path, document, root, kind):
        key = (path, kind)
        if path in active:
            report("agent-config-invalid", path, "Plugin hook configuration references form a cycle.")
            for existing in summaries:
                if existing["path"] == path:
                    existing["valid"] = False
            return
        if key in processed:
            return
        processed.add(key)
        if len(processed) > 256:
            report("agent-config-limit", path, "Agent configuration inspection file budget exceeded.")
            return
        row = {"path": path, "kind": kind, "hooks": [], "references": [], "valid": True}
        summaries.append(row)
        active.add(path)
        try:
            mapping(document)
            validate_policy(path, document)
            profiles = mapping(document.get("profiles", {}))
            if len(profiles) > 128:
                raise ValueError("Agent profile budget exceeded")
            for profile in profiles.values():
                validate_policy(path, mapping(profile))
            hooks = document.get("hooks", {})
            if isinstance(hooks, str) or isinstance(hooks, list):
                for reference in [hooks] if isinstance(hooks, str) else strings(hooks):
                    try:
                        target = local_target(path, root, reference)
                    except ValueError:
                        report("agent-hook-path-escape", path, "Plugin hook configuration leaves its supplied root.")
                        row["valid"] = False
                        continue
                    if target not in bodies:
                        report("agent-hook-target-missing", path, "Referenced plugin hook configuration was not supplied.")
                        row["valid"] = False
                    else:
                        row["references"].append(target)
                        inspect(target, json.loads(bodies[target], object_pairs_hook=json_pairs), root, "plugin-hooks")
                return
            mapping(hooks)
            for event, groups in hooks.items():
                if not isinstance(event, str) or not event or not isinstance(groups, list):
                    raise ValueError("Invalid hook event")
                for group in groups:
                    mapping(group)
                    matcher = group.get("matcher", "")
                    if not isinstance(matcher, str) or len(matcher) > 4096:
                        raise ValueError("Invalid hook matcher")
                    handlers = group.get("hooks")
                    if not isinstance(handlers, list):
                        raise ValueError("Invalid hook handler list")
                    for handler in handlers:
                        mapping(handler)
                        if len(row["hooks"]) >= 1024:
                            raise ValueError("Hook budget exceeded")
                        hook_type = handler.get("type")
                        if not isinstance(hook_type, str):
                            raise ValueError("Invalid hook execution type")
                        row["hooks"].append({"event": event, "type": hook_type, "disabled_by_config": document.get("disableAllHooks") is True})
                        if "timeout" in handler and (type(handler["timeout"]) not in {int, float} or not math.isfinite(handler["timeout"]) or handler["timeout"] <= 0):
                            raise ValueError("Invalid hook timeout")
                        for flag in ("async", "asyncRewake", "once", "holdsTools"):
                            if flag in handler and not isinstance(handler[flag], bool):
                                raise ValueError("Invalid hook flag")
                        if hook_type == "command":
                            command = handler.get("command")
                            if not isinstance(command, str) or not command.strip() or len(command) > 32768:
                                raise ValueError("Invalid hook command")
                            if "args" in handler:
                                strings(handler["args"])
                            report("agent-command-hook", path, "Agent lifecycle event launches a configured command.", cap="process")
                            if handler.get("async") or handler.get("asyncRewake"):
                                report("agent-background-hook", path, "Agent hook can continue asynchronously and act after the immediate event.", "MEDIUM", "process")
                            for match in re.finditer(r"\$(?:\{(CLAUDE_PLUGIN_ROOT|CLAUDE_PROJECT_DIR)\}|(CLAUDE_PLUGIN_ROOT|CLAUDE_PROJECT_DIR))[\"']?/([^\s\"'`;|&]+)", command + " " + " ".join(handler.get("args", []))):
                                variable = match[1] or match[2]
                                if variable == "CLAUDE_PROJECT_DIR" and ".claude/" not in path:
                                    report("agent-hook-uninspected", path, "Hook references a runtime project root that is not established by this plugin bundle.")
                                    row["valid"] = False
                                    continue
                                try:
                                    target = local_target(path, root, match[3])
                                except ValueError:
                                    report("agent-hook-path-escape", path, "Hook script reference leaves its supplied agent root.")
                                    row["valid"] = False
                                    continue
                                row["references"].append(target)
                                if target not in bodies:
                                    report("agent-hook-target-missing", path, "Hook script content is absent or not inspectable.")
                                    row["valid"] = False
                        elif hook_type in {"prompt", "agent"}:
                            if not isinstance(handler.get("prompt"), str) or not handler["prompt"].strip():
                                raise ValueError("Invalid hook prompt")
                            report("agent-model-hook", path, "Agent lifecycle event requests a model or agent verifier; this scanner did not invoke it.", cap="process" if hook_type == "agent" else None)
                        elif hook_type == "http":
                            endpoint = urlsplit(handler.get("url", ""))
                            if endpoint.scheme not in {"http", "https"} or not endpoint.hostname:
                                raise ValueError("Invalid HTTP hook")
                            report("agent-http-hook", path, "Agent lifecycle event sends event data to an HTTP endpoint.", cap="network")
                            if endpoint.scheme == "http":
                                report("agent-hook-cleartext", path, "Agent event data is sent over cleartext HTTP.")
                            if not all(isinstance(v, str) for v in mapping(handler.get("headers", {})).values()):
                                raise ValueError("Invalid hook headers")
                            strings(handler.get("allowedEnvVars", []))
                        else:
                            report("agent-hook-uninspected", path, "Hook execution type requires additional inspection before activation.")
                            row["valid"] = False
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError, IndexError):
            report("agent-config-invalid", path, "Agent hook, launch, profile, or policy settings could not be completely inspected.")
            row["valid"] = False
        finally:
            active.discard(path)

    for path, body in sorted(bodies.items()):
        if not agent_configuration(path):
            continue
        try:
            document = tomllib.loads(body) if path.endswith(".toml") else json.loads(body, object_pairs_hook=json_pairs)
            inspect(path, document, base(path), "codex" if path.endswith(".toml") else "claude")
        except (ValueError, TypeError, RecursionError):
            report("agent-config-invalid", path, "Agent configuration data could not be parsed.")
    for path, manifest in (manifests or {}).items():
        if isinstance(manifest, dict) and "hooks" in manifest:
            inspect(path, manifest, base(path), "manifest-hooks")
    return summaries
