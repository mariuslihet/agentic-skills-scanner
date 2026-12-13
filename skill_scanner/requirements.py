"""Bounded pip requirements/include inspection without environment or network resolution."""

import re
import shlex
from pathlib import PurePosixPath

from packaging.requirements import InvalidRequirement, Requirement
from packaging.specifiers import SpecifierSet
from packaging.utils import canonicalize_name
from packaging.version import Version


BLOCKING_REQUIREMENTS_RULES = {
    "requirements-inspection-limit", "requirements-environment-unresolved", "requirements-include-remote",
    "requirements-include-path-escape", "requirements-include-missing", "requirements-include-cycle",
    "requirements-option-uninspected", "requirements-hash-invalid", "requirements-hash-unpinned",
    "requirements-hash-missing", "requirements-pin-conflict",
}


def requirement_root(path):
    name = PurePosixPath(path).name.casefold()
    return name.startswith(("requirements", "constraints")) and name.endswith((".txt", ".in"))


def record_requirement(text, path, line, add, finding, hashes=(), constraint=False):
    try:
        requirement = Requirement(text)
        if constraint and requirement.extras:
            raise InvalidRequirement("Constraint extras are unsupported")
        exact = [s.version for s in requirement.specifier if s.operator == "==" and "*" not in s.version]
        version = None
        if len(set(exact)) == 1:
            version = str(Version(exact[0]))
            if not requirement.specifier.contains(version, prereleases=True):
                finding("requirements-pin-conflict", path, "Requirement contains contradictory exact-version constraints.", "HIGH", line)
        name = canonicalize_name(requirement.name)
        marker = str(requirement.marker) if requirement.marker else ""
        specifier = str(requirement.specifier)
        # Direct-source URLs can contain credentials. Retain the source type, never its raw value.
        description = name + (" @ [DIRECT_SOURCE]" if requirement.url else specifier)
        if marker:
            description += "; " + marker
        if not constraint:
            add("pypi", name, version, path, constraint=description, integrity=", ".join(hashes) or None)
            if version is None and not requirement.url:
                finding("dependency-range", path, "Dependency is not pinned to one exact PEP 440 version: " + name, "MEDIUM", line)
        if requirement.url:
            finding("dependency-direct-source", path, "Dependency declares a direct source: " + name, "HIGH", line)
        return {"name": name, "version": version, "specifier": specifier, "marker": marker,
                "hashes": list(hashes), "path": path, "line": line, "direct": bool(requirement.url),
                "constraint": constraint}
    except (InvalidRequirement, ValueError, TypeError):
        finding("dependency-unresolved", path, "Requirement could not be parsed as a supported PEP 508 declaration.", "HIGH", line)
        return None


def logical_lines(body):
    pending = ""
    start = 1
    for number, line in enumerate(body.splitlines(), 1):
        if not pending:
            start = number
        trailing = 0 if line.lstrip().startswith("#") else len(line) - len(line.rstrip("\\"))
        pending += line[:-1] if trailing % 2 else line
        if len(pending) > 262144:
            raise ValueError("Requirement line exceeds parsing bounds")
        if trailing % 2:
            pending += " "
            continue
        text = re.sub(r"(^|\s+)#.*$", "", pending).strip()
        if text:
            yield start, text
        pending = ""
    if pending:
        raise ValueError("Unterminated requirement continuation")


def include_path(source, target):
    if (not target or "\\" in target or ":" in target or target.startswith("/")
            or "!/" in target or any(ord(char) < 32 for char in target)):
        raise ValueError("Unsafe requirements include")
    scope, separator, relative = source.rpartition("!/")
    if not separator:
        relative = source
    parts = list(PurePosixPath(relative).parent.parts)
    for part in PurePosixPath(target).parts:
        if part == "..":
            if not parts:
                raise ValueError("Requirements include escapes its archive or bundle")
            parts.pop()
        elif part != ".":
            parts.append(part)
    if not parts:
        raise ValueError("Requirements include has no file destination")
    return (scope + "!/" if separator else "") + "/".join(parts)


def inspect_requirements(bundle, add, finding):
    bodies = bundle["bodies"]
    roots = sorted(path for path in bodies if requirement_root(path))
    cache, edges, constraints, requirements = {}, {}, {}, {}
    modes = []
    work = parse_work = 0

    def report(rule, path, line, detail, severity="HIGH"):
        finding(rule, path, detail, severity, line)

    def parse(path):
        nonlocal parse_work
        if path in cache:
            return cache[path]
        if len(cache) >= 256:
            report("requirements-inspection-limit", path, 1, "Requirements inspection exceeded its 256-file budget.")
            return []
        statements = []
        cache[path] = statements
        try:
            for line, text in logical_lines(bodies[path]):
                parse_work += 1
                if parse_work > 10000:
                    report("requirements-inspection-limit", path, line, "Requirements parsing exceeded its statement budget.")
                    break
                if "${" in text:
                    report("requirements-environment-unresolved", path, line,
                           "Requirements use environment substitution; operator variables were not expanded.")
                    continue
                include = re.match(r"^(--requirement|--constraint)(?:=|\s+)(.+)$|^(-r|-c)\s*(.+)$", text)
                if include:
                    option, target = (include[1], include[2]) if include[1] else (include[3], include[4])
                    tokens = shlex.split(target)
                    if len(tokens) != 1:
                        raise ValueError("Ambiguous requirements include")
                    if tokens[0].lower().startswith(("http://", "https://", "ftp://")):
                        report("requirements-include-remote", path, line, "External requirements includes are not fetched.")
                        continue
                    try:
                        destination = include_path(path, tokens[0])
                    except ValueError:
                        report("requirements-include-path-escape", path, line,
                               "Requirements include escapes its boundary or uses unsupported path syntax.", "CRITICAL")
                        continue
                    kind = "constraint" if option in {"-c", "--constraint"} else "requirement"
                    statements.append({"type": "include", "target": destination, "kind": kind, "line": line})
                    continue
                if text.startswith("-"):
                    tokens = shlex.split(text)
                    option, separator, value = tokens[0].partition("=")
                    values = [value] if separator else tokens[1:]
                    if option == "--require-hashes" and not values:
                        statements.append({"type": "hash-mode", "line": line})
                    elif option in {"--no-index", "--prefer-binary", "--pre", "--all-releases", "--only-final"} and not values:
                        pass
                    elif option in {"--only-binary", "--no-binary"} and len(values) == 1:
                        if option == "--no-binary" and values[0] != ":none:":
                            report("dependency-install-script", path, line, "Requirements request source builds, which can run build hooks.")
                    elif option in {"-i", "--index-url", "--extra-index-url", "-f", "--find-links", "--trusted-host"} and len(values) == 1:
                        rule = {"-i": "pip-index-override", "--index-url": "pip-index-override",
                                "--extra-index-url": "pip-extra-index", "-f": "pip-find-links",
                                "--find-links": "pip-find-links", "--trusted-host": "pip-trusted-host"}[option]
                        report(rule, path, line, "Requirements change package sources or transport trust.",
                               "MEDIUM" if rule == "pip-index-override" else "HIGH")
                        if values[0].lower().startswith("http://"):
                            report("pip-cleartext-index", path, line, "Requirements use a cleartext package source.")
                    else:
                        if option in {"-e", "--editable"}:
                            report("dependency-install-script", path, line, "Requirements declare an editable installation.")
                        if option == "--no-require-hashes":
                            report("pip-hash-enforcement-disabled", path, line, "Requirements explicitly disable hash enforcement.")
                        report("requirements-option-uninspected", path, line,
                               "Requirements contain an option outside the supported static inspection subset.")
                    continue
                requirement, separator, options = text.partition(" --")
                hashes = []
                if separator:
                    tokens = shlex.split("--" + options)
                    index = 0
                    while index < len(tokens):
                        option, equal, value = tokens[index].partition("=")
                        if option != "--hash":
                            report("requirements-option-uninspected", path, line,
                                   "Per-requirement build settings or unsupported options require further inspection.")
                            break
                        if not equal:
                            index += 1
                            if index == len(tokens):
                                raise ValueError("Missing requirements hash value")
                            value = tokens[index]
                        if not re.fullmatch(r"(?:sha256:[0-9a-fA-F]{64}|sha384:[0-9a-fA-F]{96}|sha512:[0-9a-fA-F]{128})", value):
                            report("requirements-hash-invalid", path, line, "Requirements hash is weak, malformed, or unsupported.")
                        else:
                            hashes.append(value.lower())
                        index += 1
                statements.append({"type": "requirement", "text": requirement, "hashes": hashes, "line": line,
                                   "hash_requested": bool(hashes) or bool(separator and "--hash" in options)})
        except (ValueError, KeyError):
            report("dependency-parse-error", path, 1, "Requirements syntax could not be completely inspected.")
        return statements

    # A conventionally named requirements file used only through -c is a constraint source,
    # not an independent installation list. Discover these roles without reading outside bodies.
    constraint_targets, requirement_targets, discovered = set(), set(), set()
    pending = list(roots)
    while pending:
        path = pending.pop()
        if path in discovered or path not in bodies:
            continue
        discovered.add(path)
        for statement in parse(path):
            if statement["type"] == "include":
                target = statement["target"]
                (constraint_targets if statement["kind"] == "constraint" else requirement_targets).add(target)
                pending.append(target)

    for root in roots:
        installed, restricted, visited = [], [], set()
        hash_mode = False
        constraint_root = (PurePosixPath(root).name.casefold().startswith("constraints")
                           or root in constraint_targets and root not in requirement_targets)

        def walk(path, constraint, active=()):
            nonlocal work, hash_mode
            if path in active:
                report("requirements-include-cycle", path, 1, "Requirements includes form a recursive cycle.")
                return
            if len(active) >= 32 or work >= 10000:
                report("requirements-inspection-limit", path, 1, "Requirements traversal exceeded its depth or work budget.")
                return
            if (path, constraint) in visited:
                return
            visited.add((path, constraint))
            if path not in bodies:
                report("requirements-include-missing", path, 1, "Included requirements file is absent or not inspectable text.")
                return
            for statement in parse(path):
                work += 1
                if work > 10000:
                    report("requirements-inspection-limit", path, statement["line"], "Requirements traversal exceeded its work budget.")
                    break
                if statement["type"] == "include":
                    edge = {"source": path, "target": statement["target"], "kind": statement["kind"], "line": statement["line"]}
                    edges[(path, edge["target"], edge["kind"], edge["line"])] = edge
                    walk(edge["target"], edge["kind"] == "constraint", active + (path,))
                elif statement["type"] == "hash-mode":
                    hash_mode = True
                else:
                    hash_mode = hash_mode or statement["hash_requested"]
                    item = record_requirement(statement["text"], path, statement["line"], add, finding,
                                              statement["hashes"], constraint)
                    if item:
                        (restricted if constraint else installed).append(item)
                        if constraint:
                            constraints[(path, item["line"])] = item
                        else:
                            key = (path, item["line"])
                            previous_roots = requirements.get(key, {}).get("roots", [])
                            requirements[key] = {**item, "roots": sorted(set(previous_roots + [root]))}

        walk(root, constraint_root)
        if hash_mode and installed:
            modes.append(root)
            for item in installed:
                if item["version"] is None or item["direct"]:
                    report("requirements-hash-unpinned", item["path"], item["line"],
                           "Hash-checking mode requires a supported exact package version.")
                if not item["hashes"]:
                    report("requirements-hash-missing", item["path"], item["line"],
                           "An installed requirement lacks a per-line hash in hash-checking mode.")
        pins = {}
        for item in installed:
            if item["marker"] or item["version"] is None:
                continue
            if item["name"] in pins and Version(pins[item["name"]]) != Version(item["version"]):
                report("requirements-pin-conflict", item["path"], item["line"],
                       "Requirements select different unconditional exact versions for the same package.")
            pins[item["name"]] = item["version"]
            for limit in restricted:
                if limit["name"] == item["name"] and not limit["marker"] and not limit["direct"]:
                    if not SpecifierSet(limit["specifier"]).contains(item["version"], prereleases=True):
                        report("requirements-pin-conflict", item["path"], item["line"],
                               "An unconditional exact requirement conflicts with an included constraint.")
    return {"roots": roots, "files": sorted(cache), "edges": list(edges.values()),
            "constraints": list(constraints.values()), "requirements": list(requirements.values()), "hash_mode_roots": modes}
