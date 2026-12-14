"""Inspect Yarn configuration and executable replacement files as inert data."""
import re
from pathlib import PurePosixPath

import yaml

from .requirements import include_path
from .yaml_data import parse_yaml_mapping

YARN_CONFIG_BLOCKS = {"yarn-config-invalid", "yarn-executable-missing", "yarn-executable-escape"}


def inspect_yarn_configuration(bodies, add):
    summaries = []
    for path, body in sorted(bodies.items()):
        if PurePosixPath(path).name != ".yarnrc.yml":
            continue
        summary = {"path": path, "executables": [], "valid": True}
        summaries.append(summary)
        locations = {}

        def report(rule, detail, address=(), severity="HIGH", cap=None):
            if rule in YARN_CONFIG_BLOCKS:
                summary["valid"] = False
            add(rule, severity, "configuration", path, locations.get(address, 1), detail=detail,
                include_snippet=False, cap=cap, node="yarn-configuration")

        def executable(value, address):
            report("yarn-executable-override", "Yarn loads a project-supplied executable or plugin.", address, cap="process")
            if not isinstance(value, str) or not value or "${" in value:
                raise ValueError
            try:
                target = include_path(path, value)
                base = path.rsplit("/", 1)[0] + "/" if "/" in path else ""
                if not target.startswith(base):
                    raise ValueError
            except ValueError:
                report("yarn-executable-escape", "Yarn executable reference escapes its project or is not a local path.", address)
                return
            summary["executables"].append(target)
            if target not in bodies:
                report("yarn-executable-missing", "Referenced Yarn executable is absent or not inspectable as source.", address)

        def settings(document, address=()):
            if not isinstance(document, dict):
                raise ValueError
            for key, value in document.items():
                where = address + (key,)
                if key in {"enableStrictSsl", "enableScripts", "enableImmutableInstalls", "enableHardenedMode", "ignorePath"}:
                    if value not in {"true", "false"}:
                        raise ValueError
                    if key == "enableStrictSsl" and value == "false":
                        report("yarn-tls-verification-disabled", "Yarn disables TLS certificate verification.", where, cap="network")
                    elif key == "enableScripts" and value == "true":
                        report("yarn-dependency-scripts-enabled", "Yarn explicitly permits dependency build scripts.", where, cap="process")
                    elif key in {"enableImmutableInstalls", "enableHardenedMode"} and value == "false":
                        report("yarn-install-protection-disabled", "Yarn explicitly disables an installation integrity protection.", where)
                elif key == "checksumBehavior":
                    if value not in {"throw", "reset", "update", "ignore"}:
                        raise ValueError
                    if value in {"update", "ignore"}:
                        report("yarn-checksum-bypass", "Yarn accepts or rewrites mismatched cache checksums.", where)
                elif key == "unsafeHttpWhitelist":
                    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
                        raise ValueError
                    if value:
                        report("yarn-cleartext-allowlist", "Yarn permits cleartext HTTP registry traffic.", where, cap="network")
                elif key in {"npmAuthToken", "npmAuthIdent"}:
                    if not isinstance(value, str):
                        raise ValueError
                    if value and not re.fullmatch(r"\$\{[A-Za-z_][A-Za-z0-9_]*(?::?-)?\}", value):
                        report("yarn-inline-auth", "Yarn configuration contains literal authentication material.", where, "CRITICAL")
                elif key in {"npmRegistryServer", "npmPublishRegistry", "npmAuditRegistry", "httpProxy", "httpsProxy"}:
                    if not isinstance(value, str):
                        raise ValueError
                    if value.casefold().startswith("http://"):
                        report("yarn-cleartext-source", "Yarn uses a cleartext registry or proxy endpoint.", where, cap="network")
                elif key in {"npmScopes", "npmRegistries", "networkSettings"}:
                    if not isinstance(value, dict):
                        raise ValueError
                    for name, child in value.items():
                        settings(child, where + (name,))
        try:
            document, locations = parse_yaml_mapping(body)
            settings(document)
            if "yarnPath" in document and document.get("ignorePath") != "true":
                executable(document["yarnPath"], ("yarnPath",))
            if "plugins" in document:
                plugins = document["plugins"]
                if not isinstance(plugins, list) or len(plugins) > 256:
                    raise ValueError
                for index, plugin in enumerate(plugins):
                    if not isinstance(plugin, dict) or "path" not in plugin:
                        raise ValueError
                    executable(plugin["path"], ("plugins", index, "path"))
        except (ValueError, TypeError, yaml.YAMLError):
            report("yarn-config-invalid", "Yarn security settings or execution references could not be fully inspected.")
    return summaries
