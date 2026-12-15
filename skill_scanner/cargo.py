"""Bounded Cargo lock graph and build-surface inspection, without invoking Cargo."""
import re
import tomllib
from pathlib import PurePosixPath
from urllib.parse import urlsplit

from .advisories import version_key
from .requirements import include_path

CARGO_BLOCKS = {"cargo-lock-invalid", "cargo-source-unresolved", "cargo-reference-unresolved", "cargo-build-path-escape", "cargo-build-missing"}


def inspect_cargo_lock(bundle, path, add, finding):
    result = {"path": path, "complete": True, "packages": 0, "edges": [], "artifact_pins": []}

    def report(rule, detail):
        result["complete"] = False
        finding(rule, path, detail)

    try:
        lock = tomllib.loads(bundle["bodies"][path])
        if type(lock.get("version")) is not int or lock["version"] not in {3, 4}:
            raise ValueError
        packages = lock.get("package")
        if not isinstance(packages, list) or not packages or len(packages) > 5000:
            raise ValueError
        indexed, identities = {}, set()
        for package in packages:
            if not isinstance(package, dict) or not isinstance(package.get("name"), str) or not re.fullmatch(r"[A-Za-z0-9_-]+", package["name"]):
                raise ValueError
            name, version, source = package["name"], package["version"], package.get("source")
            version_key("crates.io", version)
            identity = (name, version, source)
            if identity in identities:
                raise ValueError
            identities.add(identity)
            indexed.setdefault(name, []).append(package)
            checksum = package.get("checksum")
            resolved = source is not None
            if source is not None:
                if not isinstance(source, str):
                    raise ValueError
                if source.startswith("registry+"):
                    endpoint = urlsplit(source[len("registry+"):].removeprefix("sparse+"))
                    if endpoint.scheme != "https" or not endpoint.hostname:
                        report("cargo-source-unresolved", "Cargo registry transport is not a statically inspectable HTTPS source.")
                    if not isinstance(checksum, str) or not re.fullmatch(r"[0-9a-f]{64}", checksum):
                        raise ValueError
                    result["artifact_pins"].append({"name": name, "version": version, "path": path, "checksum": checksum, "source": source})
                elif source.startswith("git+"):
                    endpoint = urlsplit(source[4:])
                    if endpoint.scheme not in {"https", "ssh"} or not endpoint.hostname or not re.fullmatch(r"[0-9a-f]{40}", endpoint.fragment):
                        report("cargo-source-unresolved", "Cargo Git source lacks a full immutable commit or supported transport.")
                else:
                    report("cargo-source-unresolved", "Cargo source protocol requires additional inspection.")
            add("cargo", name, version, path, resolved=resolved, integrity="sha256:" + checksum if checksum else None,
                origin="cargo-lock" if source else "cargo-workspace")
            result["packages"] += 1
        work = 0
        counts = {}
        for name, version, source in identities:
            key = name + "@" + version
            counts[key] = counts.get(key, 0) + 1
        result["ambiguous_identities"] = sorted(key for key, count in counts.items() if count > 1)
        for package in packages:
            dependencies = package.get("dependencies", [])
            if not isinstance(dependencies, list):
                raise ValueError
            for reference in dependencies:
                if not isinstance(reference, str):
                    raise ValueError
                match = re.fullmatch(r"([A-Za-z0-9_-]+)(?: ([^ ()]+))?(?: \(([^)]+)\))?", reference)
                if not match:
                    raise ValueError
                name, version, source = match.groups()
                pool = indexed.get(name, [])
                work += len(pool)
                if work > 100000 or len(result["edges"]) >= 50000:
                    raise ValueError
                matches = [p for p in pool if (version is None or p["version"] == version) and (source is None or p.get("source") == source)]
                if len(matches) != 1:
                    report("cargo-reference-unresolved", "Cargo dependency reference has no unique locked target.")
                else:
                    target = matches[0]
                    result["edges"].append({"source": package["name"] + "@" + package["version"],
                                            "target": target["name"] + "@" + target["version"], "registry": target.get("source")})
    except (ValueError, KeyError, TypeError, AttributeError):
        report("cargo-lock-invalid", "Cargo lock schema, identity, checksums, or graph exceeded supported inspection bounds.")
    return result


def inspect_cargo_builds(bodies, add):
    for path, body in sorted(bodies.items()):
        if PurePosixPath(path).name != "Cargo.toml":
            continue
        def report(rule, detail, cap=None):
            add(rule, "HIGH", "rust-build", path, detail=detail, include_snippet=False, cap=cap)
        try:
            manifest = tomllib.loads(body)
            package = manifest.get("package", {})
            library = manifest.get("lib", {})
            if not isinstance(package, dict) or not isinstance(library, dict):
                raise ValueError
            if library.get("proc-macro") is True:
                report("cargo-procedural-macro", "Rust library declares a procedural macro that executes during compilation.", "process")
            build = package.get("build")
            default = include_path(path, "build.rs")
            if build is False or build is None and default not in bodies:
                continue
            if build is None or build is True:
                build = "build.rs"
            if not isinstance(build, str) or not build:
                raise ValueError
            report("cargo-build-script", "Rust package declares a build script executed during compilation.", "process")
            try:
                target = include_path(path, build)
                base = path.rsplit("/", 1)[0] + "/" if "/" in path else ""
                if not target.startswith(base):
                    raise ValueError
            except ValueError:
                report("cargo-build-path-escape", "Rust build-script reference leaves its supplied project boundary.")
                continue
            if target not in bodies:
                report("cargo-build-missing", "Rust build-script source is absent or not inspectable.")
        except (ValueError, TypeError, AttributeError):
            report("cargo-lock-invalid", "Rust build metadata could not be fully inspected.")
