"""Offline pnpm v9 package, snapshot, importer, and manifest inspection."""

import base64
import json
import re
from pathlib import PurePosixPath

import yaml

from .advisories import version_key
from .inventory import json_pairs, unsafe_member
from .yaml_data import parse_yaml_documents


GROUPS = ("dependencies", "devDependencies", "optionalDependencies")
BOOT_GROUPS = ("configDependencies", "packageManagerDependencies")
PACKAGE = re.compile(r"(@[a-zA-Z0-9._~-]+/[a-zA-Z0-9._~-]+|[a-zA-Z0-9._~-]+)@(.+)")


def mapping(value):
    if not isinstance(value, dict):
        raise ValueError("Expected pnpm mapping")
    return value


def valid_integrity(value):
    if not isinstance(value, str) or not value.strip():
        return False
    try:
        for token in value.split():
            algorithm, separator, encoded = token.partition("-")
            if not separator or algorithm not in {"sha256", "sha384", "sha512"}:
                return False
            raw = base64.b64decode(encoded, validate=True)
            if len(raw) != {"sha256": 32, "sha384": 48, "sha512": 64}[algorithm]:
                return False
            if base64.b64encode(raw).decode() != encoded:
                return False
        return True
    except ValueError:
        return False


def package_identity(key):
    base = key.split("(", 1)[0]
    depth = 0
    for char in key[len(base):]:
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
        elif depth == 0:
            raise ValueError("Invalid pnpm peer suffix")
        if depth < 0 or depth > 64:
            raise ValueError("Invalid pnpm peer suffix nesting")
    if depth:
        raise ValueError("Unbalanced pnpm peer suffix")
    match = PACKAGE.fullmatch(base)
    if not match or len(match[2]) > 200:
        raise ValueError("Unsupported pnpm package identity")
    version_key("npm", match[2])
    return base, match[1], match[2]


def inspect_pnpm(bundle, path, add, finding):
    try:
        documents = parse_yaml_documents(bundle["bodies"][path])
        for index, (document, locations) in enumerate(documents):
            def report(rule, detail, severity="HIGH", address=()):
                finding(rule, path, detail, severity, locations.get(address, 1))

            if document.get("lockfileVersion") != "9.0":
                report("lock-format-unsupported", "Only pnpm v9 lockfile documents are currently inspected.")
                continue
            packages = mapping(document.get("packages", {}))
            snapshots = mapping(document.get("snapshots", {}))
            importers = mapping(document.get("importers"))
            if document.get("patchedDependencies") or document.get("pnpmfileChecksum") or document.get("untrackedPnpmfileReadPackageHook") == "true":
                report("pnpm-feature-uninspected", "pnpm patches or resolution hooks require inspection beyond this registry lockfile reader.")
            for key, package in packages.items():
                mapping(package)
                try:
                    _, name, version = package_identity(key)
                except ValueError:
                    report("dependency-unresolved", "pnpm package key is a direct source or unsupported registry/runtime form.", address=("packages", key))
                    continue
                resolution = mapping(package.get("resolution"))
                integrity = resolution.get("integrity", "")
                if not isinstance(integrity, str):
                    raise ValueError("Invalid pnpm integrity value")
                add("npm", name, version, path, resolved=True, integrity=integrity)
                if not valid_integrity(integrity):
                    report("lock-integrity-missing", "pnpm package lacks a supported, well-formed SHA-2 artifact hash: " + name,
                           address=("packages", key, "resolution"))
                if any(key in resolution for key in ("tarball", "directory", "repo", "commit", "type", "variants")):
                    report("dependency-direct-source", "pnpm resolution uses a custom source or platform variant: " + name,
                           address=("packages", key, "resolution"))
                    report("pnpm-feature-uninspected", "Custom pnpm sources and platform variants are outside registry dependency coverage.",
                           address=("packages", key, "resolution"))
                if package.get("requiresBuild") == "true":
                    report("dependency-install-script", "pnpm package declares build/install behavior: " + name, address=("packages", key))
                if package.get("deprecated"):
                    report("dependency-deprecated", "pnpm package is marked deprecated: " + name, "MEDIUM", ("packages", key))

            def reference(name, value, address):
                if not isinstance(name, str) or not isinstance(value, str) or not value:
                    raise ValueError("Invalid pnpm dependency reference")
                if value.startswith(("link:", "file:", "http:", "https:", "git", "workspace:")):
                    report("dependency-direct-source", "pnpm dependency resolves to a local or direct source: " + name, address=address)
                    report("dependency-unresolved", "Local/direct pnpm dependency is not resolved by this registry lockfile reader.", address=address)
                    return
                head = value.split("(", 1)[0]
                target = value if "@" in head else name + "@" + value
                try:
                    package_identity(target)
                except ValueError:
                    report("dependency-unresolved", "Unsupported pnpm alias, registry, or runtime reference.", address=address)
                    return
                if target not in snapshots:
                    report("lock-package-missing", "pnpm dependency has no matching resolved snapshot: " + name, address=address)

            for key, snapshot in snapshots.items():
                mapping(snapshot)
                base = key.split("(", 1)[0]
                try:
                    package_identity(key)
                except ValueError:
                    report("dependency-unresolved", "Unsupported or malformed pnpm snapshot identity.", address=("snapshots", key))
                if base not in packages:
                    report("lock-package-missing", "pnpm snapshot lacks its package metadata entry.", address=("snapshots", key))
                for group in ("dependencies", "optionalDependencies"):
                    for name, value in mapping(snapshot.get(group, {})).items():
                        reference(name, value, ("snapshots", key, group, name))

            project_document = index == len(documents) - 1
            parent = path.rsplit("/", 1)[0] + "/" if "/" in path else ""
            if project_document and parent + "package.json" in bundle["bodies"] and "." not in importers:
                report("lock-package-missing", "pnpm lockfile has no root importer for the supplied package.json.")
            for project, importer in importers.items():
                mapping(importer)
                if (not project or "\\" in project or unsafe_member(project)
                        or str(PurePosixPath(project)) != project):
                    report("pnpm-importer-path-escape", "pnpm importer path escapes or ambiguously addresses the lockfile workspace.",
                           address=("importers", project))
                    continue
                groups = GROUPS if project_document else BOOT_GROUPS
                for group in groups:
                    for name, dependency in mapping(importer.get(group, {})).items():
                        mapping(dependency)
                        if not isinstance(dependency.get("specifier"), str):
                            raise ValueError("Missing pnpm dependency specifier")
                        reference(name, dependency.get("version"), ("importers", project, group, name))
                if not project_document:
                    # Do not silently skip a project graph accidentally placed in a boot document.
                    if any(importer.get(group) for group in GROUPS):
                        report("pnpm-feature-uninspected", "First document of a two-document lockfile must contain boot dependencies only.")
                    continue
                if any(importer.get(group) for group in BOOT_GROUPS):
                    report("pnpm-feature-uninspected", "Boot dependencies must be in a separate first lockfile document.")
                manifest_path = parent + (project + "/" if project != "." else "") + "package.json"
                if manifest_path not in bundle["bodies"]:
                    report("pnpm-manifest-unavailable", "Importer package.json was not supplied; manifest drift cannot be checked.",
                           "MEDIUM", ("importers", project))
                    continue
                manifest = mapping(json.loads(bundle["bodies"][manifest_path], object_pairs_hook=json_pairs))
                for group in GROUPS:
                    requested = mapping(manifest.get(group, {}))
                    if any(not isinstance(value, str) for value in requested.values()):
                        raise ValueError("Invalid manifest dependency constraint")
                    locked = {name: mapping(dependency).get("specifier")
                              for name, dependency in mapping(importer.get(group, {})).items()}
                    if requested != locked:
                        report("lock-manifest-drift", "pnpm importer differs from the supplied manifest in " + group,
                               address=("importers", project, group))
        return True
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError, yaml.YAMLError):
        finding("dependency-parse-error", path,
                "pnpm lockfile could not be completely inspected: malformed data, duplicate keys, aliases, or parsing bounds.")
        return False
