"""PEP 751 registry artifacts, local-byte pins, and informational dependency edges."""

import re
import tomllib
from pathlib import PurePosixPath
from urllib.parse import urlsplit

from packaging.markers import Marker
from packaging.specifiers import SpecifierSet
from packaging.utils import canonicalize_name
from packaging.version import Version

from .requirements import include_path


PYLOCK_BLOCKS = {"pylock-invalid", "pylock-source-unresolved", "pylock-reference-unresolved",
                 "pylock-artifact-missing", "pylock-artifact-mismatch", "pylock-path-escape"}


def pylock_name(name):
    return bool(re.fullmatch(r"pylock(?:\.[^.]+)?\.toml", name))


def inspect_pylock(bundle, path, add, finding):
    result = {"path": path, "complete": True, "packages": [], "artifact_count": 0, "local_artifacts": []}
    files = {f["path"]: f for f in bundle["files"]}

    def report(rule, detail, severity="HIGH"):
        if rule in PYLOCK_BLOCKS:
            result["complete"] = False
        finding(rule, path, detail, severity)

    def mapping(value):
        if not isinstance(value, dict):
            raise ValueError("Invalid pylock table")
        return value

    try:
        lock = tomllib.loads(bundle["bodies"][path])
        if lock.get("lock-version") != "1.0" or not isinstance(lock.get("created-by"), str):
            raise ValueError("Unsupported pylock version or producer")
        if "requires-python" in lock:
            SpecifierSet(lock["requires-python"])
        environments = lock.get("environments", [])
        if not isinstance(environments, list):
            raise ValueError("Invalid pylock environments")
        for marker in environments:
            Marker(marker)
        packages = lock.get("packages")
        if not isinstance(packages, list) or len(packages) > 5000:
            raise ValueError("Invalid pylock package array")
        for package in packages:
            mapping(package)
            name = canonicalize_name(package["name"], validate=True)
            marker = package.get("marker", "")
            if marker:
                Marker(marker)
            if package.get("requires-python"):
                SpecifierSet(package["requires-python"])
            direct = [key for key in ("vcs", "directory", "archive") if key in package]
            if len(direct) > 1 or direct and ("wheels" in package or "sdist" in package):
                raise ValueError("Conflicting pylock source families")
            version = str(Version(package["version"])) if "version" in package else None
            result["packages"].append({"name": name, "version": version, "marker": marker})
            if direct and direct[0] in {"vcs", "directory"}:
                report("pylock-source-unresolved", "Source-tree or VCS package requires additional content inspection.")
                add("pypi", name, version, path, origin="pylock-source")
                continue
            if version is None:
                raise ValueError("Registry/archive package lacks stable version")
            artifacts = package.get("wheels", [])
            if not isinstance(artifacts, list):
                raise ValueError("Invalid pylock wheels")
            artifacts = list(artifacts)
            for key in ("sdist", "archive"):
                if key in package:
                    artifacts.append(package[key])
            if not artifacts:
                raise ValueError("Locked package lacks artifacts")
            pins = []
            for artifact in artifacts:
                mapping(artifact)
                result["artifact_count"] += 1
                if result["artifact_count"] > 10000:
                    raise ValueError("Pylock artifact budget exceeded")
                hashes = mapping(artifact.get("hashes"))
                strong = {}
                for algorithm, length in (("sha256", 64), ("sha384", 96), ("sha512", 128)):
                    if algorithm in hashes:
                        if not isinstance(hashes[algorithm], str) or not re.fullmatch(r"[0-9a-fA-F]{" + str(length) + "}", hashes[algorithm]):
                            raise ValueError("Malformed artifact hash")
                        strong[algorithm] = hashes[algorithm].lower()
                if not strong:
                    raise ValueError("Artifact has no supported strong hash")
                pins.extend(key + ":" + value for key, value in strong.items())
                if "size" in artifact and (not isinstance(artifact["size"], int) or isinstance(artifact["size"], bool) or artifact["size"] < 0):
                    raise ValueError("Invalid pylock artifact size")
                if ("url" in artifact) == ("path" in artifact):
                    raise ValueError("Artifact needs exactly one URL or path")
                if "url" in artifact:
                    endpoint = urlsplit(artifact["url"])
                    if endpoint.scheme not in {"https", "http"} or not endpoint.hostname:
                        report("pylock-source-unresolved", "Artifact URL uses an unsupported source form.")
                    elif endpoint.scheme == "http":
                        report("pylock-cleartext-source", "Locked artifact uses cleartext HTTP.")
                else:
                    try:
                        target = include_path(path, artifact["path"])
                    except (ValueError, TypeError):
                        report("pylock-path-escape", "Local artifact path escapes the lockfile bundle or uses unsupported syntax.")
                        continue
                    file = files.get(target)
                    status = "missing" if file is None else "matched" if all(file.get(key) == value for key, value in strong.items()) and ("size" not in artifact or file["size"] == artifact["size"]) else "mismatch"
                    result["local_artifacts"].append({"name": name, "path": target, "status": status})
                    if status != "matched":
                        report("pylock-artifact-missing" if file is None else "pylock-artifact-mismatch", "Local artifact is missing or disagrees with its pylock bytes/size pin.", "HIGH" if file is None else "CRITICAL")
            add("pypi", name, version, path, resolved=True, constraint=marker or None, integrity=", ".join(pins), origin="pylock")
        by_name = {}
        for package in packages:
            mapping(package)
            by_name.setdefault(canonicalize_name(package["name"]), []).append(package)
        reference_work = 0
        for package in packages:
            references = package.get("dependencies", [])
            if not isinstance(references, list):
                raise ValueError("Invalid pylock dependency references")
            for reference in references:
                mapping(reference)
                if not reference or not isinstance(reference.get("name"), str):
                    raise ValueError("Dependency reference lacks name")
                pool = by_name.get(canonicalize_name(reference["name"]), [])
                reference_work += max(1, len(pool))
                if reference_work > 100000:
                    raise ValueError("Pylock reference budget exceeded")
                targets = [candidate for candidate in pool if all(canonicalize_name(candidate["name"]) == canonicalize_name(value)
                           if key == "name" else candidate.get(key) == value for key, value in reference.items())]
                if len(targets) != 1:
                    report("pylock-reference-unresolved", "Informational dependency reference is missing or ambiguous.")
        return result
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        report("pylock-invalid", "Pylock version, source, marker, package, or hash metadata could not be completely inspected.")
        return result
