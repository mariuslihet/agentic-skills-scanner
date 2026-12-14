"""Modern Yarn schema-8 dependency and cache-pin audit; no package resolution."""

import json
import re

import yaml

from .advisories import version_key
from .inventory import json_pairs
from .requirements import include_path
from .yaml_data import parse_yaml_mapping


YARN_BLOCKS = {"yarn-lock-invalid", "yarn-source-unresolved", "yarn-reference-missing", "yarn-workspace-missing"}
IDENTITY = re.compile(r"(@[A-Za-z0-9._~-]+/[A-Za-z0-9._~-]+|[A-Za-z0-9._~-]+)@(npm|workspace|patch):(.+)")


def descriptor(name, value):
    if not isinstance(value, str):
        raise ValueError("Invalid Yarn dependency descriptor")
    return name + "@" + (value if re.match(r"^[a-z][a-z-]*:", value) else "npm:" + value)


def inspect_yarn(bundle, path, add, finding):
    result = {"path": path, "complete": True, "entries": [], "edges": [], "cache_checksums": 0}

    def report(rule, detail, address=(), severity="HIGH"):
        if rule in YARN_BLOCKS or rule == "lock-format-unsupported":
            result["complete"] = False
        finding(rule, path, detail, severity, locations.get(address, 1))

    def mapping(value):
        if not isinstance(value, dict):
            raise ValueError("Invalid Yarn mapping")
        return value

    locations = {}
    try:
        if "# yarn lockfile v1" in bundle["bodies"][path][:1000]:
            report("lock-format-unsupported", "Yarn Classic is recognized but requires its separate non-YAML grammar reader.")
            return result
        document, locations = parse_yaml_mapping(bundle["bodies"][path], max_nodes=80000)
        metadata = mapping(document.get("__metadata"))
        if metadata.get("version") != "8":
            report("lock-format-unsupported", "Only modern Yarn schema 8 is currently inspected.")
            return result
        entries = {key: mapping(value) for key, value in document.items() if key != "__metadata"}
        if len(entries) > 5000:
            raise ValueError("Yarn package budget exceeded")
        selectors = {}
        for key in entries:
            if len(key) > 32768:
                raise ValueError("Yarn selector budget exceeded")
            for selector in key.split(", "):
                if selector in selectors:
                    raise ValueError("Ambiguous Yarn descriptor")
                selectors[selector] = key
        parent = path.rsplit("/", 1)[0] + "/" if "/" in path else ""
        manifest = mapping(json.loads(bundle["bodies"][parent + "package.json"], object_pairs_hook=json_pairs)) if parent + "package.json" in bundle["bodies"] else {}
        overrides = mapping(manifest.get("resolutions", {}))
        def target_descriptor(name, value):
            requested = descriptor(name, value)
            if requested in selectors:
                return selectors[requested]
            override = overrides.get(requested, overrides.get(name, overrides.get("**/" + name)))
            return selectors.get(descriptor(name, override)) if override is not None else None
        for key, entry in entries.items():
            match = IDENTITY.fullmatch(entry.get("resolution", ""))
            if not match:
                report("yarn-source-unresolved", "Yarn resolution uses an unsupported source protocol.", (key, "resolution"))
                continue
            name, protocol, source = match.groups()
            cache = entry.get("checksum")
            if cache is not None:
                if not isinstance(cache, str) or not re.fullmatch(r"(?:[0-9a-fA-F]{1,16}/)?[0-9a-fA-F]{128}", cache):
                    raise ValueError("Malformed Yarn cache checksum")
                result["cache_checksums"] += 1
            if protocol == "workspace":
                try:
                    manifest_path = include_path(path, source.rstrip("/") + "/package.json")
                    if not manifest_path.startswith(parent):
                        raise ValueError("Workspace leaves the supplied project")
                except ValueError:
                    report("yarn-workspace-missing", "Workspace reference escapes the supplied project boundary.", (key,))
                    continue
                if manifest_path not in bundle["bodies"]:
                    report("yarn-workspace-missing", "Workspace package manifest was not supplied.", (key,))
                    continue
                workspace_manifest = mapping(json.loads(bundle["bodies"][manifest_path], object_pairs_hook=json_pairs))
                if workspace_manifest.get("name") != name:
                    raise ValueError("Workspace identity disagrees with lock")
                version = workspace_manifest.get("version")
                if version is not None:
                    version_key("npm", version)
                add("npm", name, version, manifest_path, origin="yarn-workspace")
            else:
                version = entry.get("version")
                version_key("npm", version)
                if protocol == "npm" and source != version:
                    raise ValueError("Yarn resolution and version disagree")
                add("npm", name, version, path, resolved=True, origin="yarn-lock")
                if cache is None:
                    report("yarn-checksum-missing", "Registry resolution lacks a cache ZIP checksum.", (key,))
                if protocol == "patch":
                    report("yarn-source-unresolved", "Patched package content depends on external or built-in Yarn patch material.", (key,))
            result["entries"].append({"name": name, "version": version, "protocol": protocol, "cache_checksum": cache})
        work = 0
        for key, entry in entries.items():
            for group in ("dependencies", "optionalDependencies"):
                for name, value in mapping(entry.get(group, {})).items():
                    work += 1
                    if work > 50000:
                        raise ValueError("Yarn edge budget exceeded")
                    target = target_descriptor(name, value)
                    if target is None:
                        report("yarn-reference-missing", "Yarn dependency descriptor has no locked target.", (key, group, name))
                    else:
                        result["edges"].append({"source_line": locations.get((key,), 1), "dependency": name,
                                                "target_line": locations.get((target,), 1), "group": group})
        if parent + "package.json" in bundle["bodies"]:
            if overrides:
                report("yarn-resolution-overrides", "Manifest declares dependency resolution overrides requiring review.", severity="MEDIUM")
            for group in ("dependencies", "devDependencies", "optionalDependencies"):
                for name, value in mapping(manifest.get(group, {})).items():
                    if target_descriptor(name, value) is None:
                        report("yarn-reference-missing", "Manifest dependency descriptor is absent from the lock.")
        return result
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError, yaml.YAMLError):
        report("yarn-lock-invalid", "Yarn lock structure, package identity, checksum, or parsing bounds could not be completely inspected.")
        return result
