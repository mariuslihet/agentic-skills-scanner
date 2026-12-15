"""Bounded uv/Poetry graphs, manifest freshness, and supplied artifact checks."""
import hashlib
import json
import re
import tomllib
from pathlib import PurePosixPath
from urllib.parse import unquote, urlsplit

from packaging.markers import Marker
from packaging.requirements import Requirement
from packaging.specifiers import SpecifierSet
from packaging.utils import canonicalize_name, parse_wheel_filename, parse_sdist_filename
from packaging.version import Version

from .requirements import include_path

PYTHON_LOCK_BLOCKS = {"python-lock-invalid", "python-lock-source-unresolved", "python-lock-reference-missing",
    "python-lock-manifest-drift", "python-lock-artifact-mismatch", "python-lock-path-escape"}


def poetry_content_hash(document):
    project = {k: v for k, v in document.get("project", {}).items()
               if k in {"requires-python", "dependencies", "optional-dependencies"} and v is not None}
    groups = document.get("dependency-groups", {})
    poetry = document.get("tool", {}).get("poetry", {})
    legacy = {"dependencies", "source", "extras", "dev-dependencies"}
    relevant = {k: poetry.get(k) for k in (*sorted(legacy), "group")
                if poetry.get(k) is not None or k in legacy and not project and not groups}
    content = {}
    if project:
        content["project"] = project
    if groups:
        content["dependency-groups"] = groups
    content = {**content, "tool": {"poetry": relevant}} if content else relevant
    return hashlib.sha256(json.dumps(content, sort_keys=True).encode()).hexdigest()


def poetry_specifier(value):
    if value == "*":
        return SpecifierSet()
    if value.startswith("^"):
        lower = Version(value[1:])
        parts = list(lower.release) + [0] * (3 - len(lower.release))
        index = next((i for i, part in enumerate(parts) if part), len(lower.release) - 1)
        upper = parts[:]
        upper[index] += 1
        upper[index + 1:] = [0] * (len(upper) - index - 1)
        return SpecifierSet(">=" + str(lower) + ",<" + ".".join(map(str, upper)))
    if value.startswith("~") and not value.startswith("~="):
        lower = Version(value[1:])
        parts = list(lower.release)
        index = 0 if len(parts) == 1 else 1
        parts[index] += 1
        parts[index + 1:] = [0] * (len(parts) - index - 1)
        return SpecifierSet(">=" + str(lower) + ",<" + ".".join(map(str, parts)))
    return SpecifierSet(value if value[:1] in "<>=!~" else "==" + value)


def uv_manifest_matches(document, package, lock_manifest=None):
    """Compare declared membership, extras and constraints to uv's retained metadata."""
    def declared(value):
        requirement = Requirement(value)
        return (canonicalize_name(requirement.name), str(requirement.specifier),
                tuple(sorted(requirement.extras)), bool(requirement.url))

    def retained(value):
        if not isinstance(value, dict):
            raise ValueError("Invalid retained dependency metadata")
        if value.get("marker"):
            Marker(value["marker"])
        return (canonicalize_name(value["name"]), str(SpecifierSet(value.get("specifier", ""))),
                tuple(sorted(value.get("extras", []))), any(k in value for k in ("url", "git", "directory", "path")))

    project = document.get("project", {})
    metadata = package.get("metadata", {})
    groups = document.get("dependency-groups", {})
    retained_groups = metadata.get("requires-dev", {})
    work = 0

    def expand(group, active=()):
        nonlocal work
        if group in active or len(active) >= 32:
            raise ValueError("Dependency group cycle or depth limit")
        declarations = groups[group]
        if not isinstance(declarations, list):
            raise ValueError("Invalid dependency group")
        result = set()
        for value in declarations:
            work += 1
            if work > 10000:
                raise ValueError("Dependency group budget exceeded")
            if isinstance(value, str):
                result.add(declared(value))
            elif isinstance(value, dict) and set(value) == {"include-group"}:
                result.update(expand(value["include-group"], (*active, group)))
            else:
                raise ValueError("Unsupported dependency group declaration")
        return result

    if {declared(v) for v in project.get("dependencies", [])} != {retained(v) for v in metadata.get("requires-dist", [])}:
        return False
    if set(groups) != set(retained_groups):
        return False
    if any(expand(group) != {retained(v) for v in retained_groups[group]} for group in groups):
        return False
    if lock_manifest is not None:
        settings = document.get("tool", {}).get("uv", {})
        for field, key in (("constraint-dependencies", "constraints"), ("override-dependencies", "overrides"), ("build-constraint-dependencies", "build-constraints")):
            declarations = set()
            for value in settings.get(field, []):
                option = {"requirement": value} if isinstance(value, str) else value
                declarations.add((declared(option["requirement"]), tuple(sorted(option.get("hashes", [])))))
            snapshots = {(retained(value), tuple(sorted(value.get("hashes", [])))) for value in lock_manifest.get(key, [])}
            if declarations != snapshots:
                return False
    return True


def inspect_python_lock(bundle, path, add, finding):
    uv = PurePosixPath(path).name == "uv.lock" or path.endswith(".py.lock") or path.endswith(".pyw.lock")
    result = {"path": path, "format": "uv" if uv else "poetry", "complete": True,
              "packages": 0, "artifacts": 0, "edges": [], "local_artifacts": [], "manifest_hash_matches": None}
    files = {f["path"]: f for f in bundle["files"]}
    parent = path.rsplit("/", 1)[0] + "/" if "/" in path else ""

    def report(rule, detail):
        if rule in PYTHON_LOCK_BLOCKS:
            result["complete"] = False
        finding(rule, path, detail)

    def mapping(value):
        if not isinstance(value, dict):
            raise ValueError("Invalid lock mapping")
        return value

    def marker(value):
        if not isinstance(value, str):
            raise ValueError("Invalid marker")
        Marker(value)

    def artifact(package, item):
        mapping(item)
        result["artifacts"] += 1
        if result["artifacts"] > 10000:
            raise ValueError("Artifact budget exceeded")
        pin = item.get("hash", "")
        match = re.fullmatch(r"(sha256|sha384|sha512):([0-9a-fA-F]+)", pin)
        if not match or len(match[2]) != {"sha256": 64, "sha384": 96, "sha512": 128}[match[1]]:
            raise ValueError("Invalid artifact hash")
        filename = item.get("file")
        if uv:
            endpoint = urlsplit(item["url"])
            if endpoint.scheme not in {"http", "https"} or not endpoint.hostname:
                raise ValueError("Unsupported artifact URL")
            if endpoint.scheme == "http":
                report("python-lock-cleartext-source", "Locked artifact uses cleartext HTTP.")
            filename = unquote(endpoint.path.rsplit("/", 1)[-1])
        if not isinstance(filename, str) or not filename or "/" in filename or "\\" in filename:
            raise ValueError("Invalid artifact filename")
        identity = parse_wheel_filename(filename)[:2] if filename.endswith(".whl") else parse_sdist_filename(filename)
        if identity != (canonicalize_name(package["name"]), Version(package["version"])):
            raise ValueError("Artifact identity disagrees with locked package")
        target = include_path(path, filename)
        if target in files:
            file = files[target]
            valid = file.get(match[1]) == match[2].lower()
            if "size" in item:
                if type(item["size"]) is not int or item["size"] < 0:
                    raise ValueError("Invalid artifact size")
                valid &= file["size"] == item["size"]
            result["local_artifacts"].append({"path": target, "status": "matched" if valid else "mismatch"})
            if not valid:
                report("python-lock-artifact-mismatch", "Supplied artifact bytes or size disagree with the lock declaration.")
        elif "size" in item and (type(item["size"]) is not int or item["size"] < 0):
            raise ValueError("Invalid artifact size")
        return pin

    try:
        lock = tomllib.loads(bundle["bodies"][path])
        if uv:
            if type(lock.get("version")) is not int or lock["version"] != 1 or type(lock.get("revision", 0)) is not int or not 0 <= lock.get("revision", 0) <= 5:
                raise ValueError("Unsupported uv schema")
            SpecifierSet(lock.get("requires-python", ""))
            for value in lock.get("resolution-markers", []):
                marker(value)
            manifest = mapping(lock.get("manifest", {}))
            for key in ("requirements", "constraints", "overrides", "build-constraints"):
                values = manifest.get(key, [])
                if not isinstance(values, list) or len(values) > 5000:
                    raise ValueError("Invalid lock manifest constraints")
                for value in values:
                    mapping(value)
                    canonicalize_name(value["name"], validate=True)
                    SpecifierSet(value.get("specifier", ""))
                    if value.get("marker"):
                        marker(value["marker"])
                    for pin in value.get("hashes", []):
                        if not isinstance(pin, str) or not re.fullmatch(r"(?:sha256:[0-9a-fA-F]{64}|sha384:[0-9a-fA-F]{96}|sha512:[0-9a-fA-F]{128})", pin):
                            raise ValueError("Invalid build/constraint hash")
        else:
            metadata = mapping(lock.get("metadata"))
            if metadata.get("lock-version") not in {"2.0", "2.1"}:
                raise ValueError("Unsupported Poetry schema")
            expected = metadata.get("content-hash")
            if not isinstance(expected, str) or not re.fullmatch(r"[0-9a-f]{64}", expected):
                raise ValueError("Invalid manifest hash")
            if parent + "pyproject.toml" in bundle["bodies"]:
                document = tomllib.loads(bundle["bodies"][parent + "pyproject.toml"])
                result["manifest_hash_matches"] = poetry_content_hash(document) == expected
                if not result["manifest_hash_matches"]:
                    report("python-lock-manifest-drift", "Poetry canonical dependency metadata differs from its manifest hash.")
        packages = lock.get("package")
        if not isinstance(packages, list) or not packages or len(packages) > 5000:
            raise ValueError("Invalid package list")
        indexed, identities = {}, set()
        for package in packages:
            mapping(package)
            name = canonicalize_name(package["name"], validate=True)
            version = str(Version(package["version"]))
            source = mapping(package.get("source", {}))
            identity = (name, version, json.dumps(source, sort_keys=True), json.dumps(package.get("markers"), sort_keys=True))
            if identity in identities:
                raise ValueError("Duplicate locked identity")
            identities.add(identity)
            indexed.setdefault(name, []).append(package)
            if "markers" in package:
                values = package["markers"].values() if isinstance(package["markers"], dict) else [package["markers"]]
                for value in values:
                    marker(value)
            local = uv and len(source) == 1 and next(iter(source)) in {"editable", "virtual"}
            registry = uv and set(source) == {"registry"} or not uv and (not source or source.get("type") == "legacy")
            pins = []
            if local:
                location = next(iter(source.values()))
                try:
                    target = include_path(path, location.rstrip("/") + "/pyproject.toml")
                    if not target.startswith(parent):
                        raise ValueError
                except (ValueError, TypeError, AttributeError):
                    report("python-lock-path-escape", "Local locked project leaves its supplied project boundary.")
                    continue
                if target not in bundle["bodies"]:
                    report("python-lock-source-unresolved", "Local locked project manifest was not supplied.")
                else:
                    project = mapping(tomllib.loads(bundle["bodies"][target]).get("project", {}))
                    if canonicalize_name(project.get("name", "")) != name or "version" in project and Version(project["version"]) != Version(version):
                        report("python-lock-manifest-drift", "Local project identity differs from its locked identity.")
                    document = tomllib.loads(bundle["bodies"][target])
                    if not uv_manifest_matches(document, package, lock.get("manifest", {})):
                        report("python-lock-manifest-drift", "uv dependency membership, extras, or constraints differ from retained lock metadata.")
            elif registry:
                url = source.get("registry", source.get("url", "https://pypi.org/simple"))
                endpoint = urlsplit(url)
                if endpoint.scheme not in {"https", "http"} or not endpoint.hostname:
                    report("python-lock-source-unresolved", "Registry source is not an inspectable HTTP(S) URL.")
                if endpoint.scheme == "http":
                    report("python-lock-cleartext-source", "Registry source uses cleartext HTTP.")
                artifacts = list(package.get("wheels", []) if uv else package.get("files", []))
                if uv and "sdist" in package:
                    artifacts.append(package["sdist"])
                if not artifacts:
                    raise ValueError("Registry package lacks artifact pins")
                pins = [artifact(package, item) for item in artifacts]
            else:
                report("python-lock-source-unresolved", "Locked VCS, archive, or directory source requires additional content inspection.")
            add("pypi", name, version, path, resolved=bool(registry), integrity=", ".join(pins) or None,
                origin=("uv" if uv else "poetry") + ("-workspace" if local else "-lock"))
            result["packages"] += 1
        work = 0
        counts = {}
        for package in packages:
            key = canonicalize_name(package["name"]) + "@" + str(Version(package["version"]))
            counts[key] = counts.get(key, 0) + 1
        result["ambiguous_identities"] = sorted(key for key, count in counts.items() if count > 1)
        for package in packages:
            groups = [("dependencies", package.get("dependencies", [] if uv else {}))]
            if uv:
                for key in ("optional-dependencies", "dev-dependencies"):
                    groups.extend((key + ":" + group, refs) for group, refs in mapping(package.get(key, {})).items())
            for group, references in groups:
                if uv and not isinstance(references, list) or not uv and not isinstance(references, dict):
                    raise ValueError("Invalid dependencies")
                refs = references if uv else [{"name": name, "constraint": value} for name, value in references.items()]
                for ref in refs:
                    mapping(ref)
                    pool = indexed.get(canonicalize_name(ref["name"]), [])
                    work += max(1, len(pool))
                    if work > 100000:
                        raise ValueError("Edge budget exceeded")
                    if uv:
                        if "marker" in ref:
                            marker(ref["marker"])
                        targets = [p for p in pool if ("version" not in ref or Version(p["version"]) == Version(ref["version"]))
                                   and ("source" not in ref or p.get("source") == ref["source"])]
                    else:
                        options = ref["constraint"] if isinstance(ref["constraint"], list) else [ref["constraint"]]
                        targets = []
                        for option in options:
                            option = {"version": option} if isinstance(option, str) else mapping(option)
                            if "markers" in option:
                                marker(option["markers"])
                            specifiers = [poetry_specifier(v.strip()) for v in option.get("version", "*").split("||")]
                            targets.extend(p for p in pool if any(s.contains(p["version"], prereleases=True) for s in specifiers))
                    if not targets or uv and len(targets) != 1:
                        report("python-lock-reference-missing", "Locked dependency has no valid unambiguous target in the supplied graph.")
                    else:
                        for target in targets:
                            result["edges"].append({"source": package["name"] + "@" + package["version"],
                                                    "target": target["name"] + "@" + target["version"], "group": group})
        return result
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        report("python-lock-invalid", "Lock schema, identity, marker, constraint, artifact, or parsing budget is unsupported or invalid.")
        return result
