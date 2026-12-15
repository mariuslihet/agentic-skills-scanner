"""Published source-package identity, build metadata and actual artifact pin bindings."""
import json
import re
import tomllib
from email.parser import Parser
from pathlib import Path, PurePosixPath

from packaging.requirements import Requirement
from packaging.specifiers import SpecifierSet
from packaging.utils import canonicalize_name, parse_sdist_filename
from packaging.version import Version

from .advisories import version_key
from .artifacts import archive_scope
from .inventory import json_pairs
from .requirements import include_path

SOURCE_PACKAGE_BLOCKS = {"sdist-metadata-invalid", "sdist-layout-invalid", "sdist-license-missing",
    "sdist-build-config-missing", "crate-metadata-invalid", "crate-layout-invalid", "crate-vcs-invalid",
    "source-artifact-pin-mismatch", "source-package-limit"}


def inspect_source_packages(bundle, add):
    files = {f["path"]: f for f in bundle["files"]}
    artifacts = [(f["path"], f, f["path"] + "!/") for f in bundle["files"] if f["kind"] == "archive"]
    if bundle.get("container"):
        artifacts.append((bundle["container"]["path"], bundle["container"], ""))
    sdists, crates = [], []
    for path, file, prefix in artifacts:
        crate = path.endswith(".crate")
        if not crate and not path.endswith((".tar.gz", ".zip")):
            continue
        members = {name[len(prefix):]: name for name in files if name.startswith(prefix) and "!/" not in name[len(prefix):]}
        metadata = [relative for relative in members if relative.count("/") == 1 and relative.endswith("/" + ("Cargo.toml" if crate else "PKG-INFO"))]
        if not metadata and not crate:
            continue
        row = {"path": path, "metadata_path": None, "name": None, "version": None, "metadata_valid": False,
               "actual_sha256": file["sha256"], "artifact_hashes": {key: file[key] for key in ("sha256", "sha384", "sha512") if key in file}, "requires_build": True}
        (crates if crate else sdists).append(row)
        def report(rule, detail, severity="HIGH", cap=None):
            add(rule, severity, "source-package", path, detail=detail, include_snippet=False, cap=cap)
        if len(sdists) + len(crates) > 256:
            report("source-package-limit", "Source package inspection exceeds the 256-artifact budget.")
            break
        try:
            if len(metadata) != 1:
                raise ValueError("Missing or ambiguous source metadata")
            relative = metadata[0]
            root = relative.split("/")[0]
            metadata_path = members[relative]
            row["metadata_path"] = metadata_path
            if metadata_path not in bundle["bodies"]:
                raise ValueError("Source metadata not inspectable")
            if any(not name.startswith(root + "/") for name in members):
                report("crate-layout-invalid" if crate else "sdist-layout-invalid", "Source archive contains files outside its package root.")
                continue
            if crate:
                document = tomllib.loads(bundle["bodies"][metadata_path])
                package = document.get("package")
                if not isinstance(package, dict) or not re.fullmatch(r"[A-Za-z0-9_-]+", package.get("name", "")):
                    raise ValueError("Invalid crate identity")
                name, version = package["name"], package["version"]
                version_key("crates.io", version)
                if root != name + "-" + version or PurePosixPath(path).name != root + ".crate":
                    report("crate-layout-invalid", "Crate filename or root differs from its declared name/version.")
                    continue
                row.update(name=name, version=version)
                vcs_path = prefix + root + "/.cargo_vcs_info.json"
                if vcs_path in bundle["bodies"]:
                    vcs = json.loads(bundle["bodies"][vcs_path], object_pairs_hook=json_pairs)
                    if not isinstance(vcs, dict) or not isinstance(vcs.get("git"), dict) or not re.fullmatch(r"[0-9a-f]{40}", vcs["git"].get("sha1", "")):
                        report("crate-vcs-invalid", "Crate VCS provenance is malformed; it does not authenticate a publisher.")
                        continue
                    subpath = vcs.get("path_in_vcs", "")
                    if not isinstance(subpath, str) or subpath.startswith("/") or "\\" in subpath or ":" in subpath or ".." in PurePosixPath(subpath).parts:
                        report("crate-vcs-invalid", "Crate VCS subdirectory is unsafe.")
                        continue
                    row["declared_commit"] = vcs["git"]["sha1"]
                    row["dirty_source"] = vcs["git"].get("dirty") is True
                row["metadata_valid"] = True
            else:
                message = Parser().parsestr(bundle["bodies"][metadata_path])
                if message.defects or any(len(message.get_all(key, [])) != 1 for key in ("Metadata-Version", "Name", "Version")):
                    raise ValueError("Ambiguous source metadata headers")
                metadata_version = message["Metadata-Version"]
                if metadata_version not in {"2.2", "2.3", "2.4", "2.5", "2.6"}:
                    raise ValueError("Unsupported source metadata version")
                name = canonicalize_name(message["Name"], validate=True)
                version = Version(message["Version"])
                if parse_sdist_filename(root + ".tar.gz") != (name, version):
                    raise ValueError("Source root disagrees with metadata identity")
                try:
                    filename_identity = parse_sdist_filename(PurePosixPath(path).name)
                except ValueError:
                    filename_identity = None
                    report("sdist-filename-unverified", "Source archive has a nonstandard filename; package identity comes from supplied metadata.")
                if filename_identity is not None and filename_identity != (name, version):
                    raise ValueError("Source filename disagrees with metadata")
                pyproject = prefix + root + "/pyproject.toml"
                if pyproject not in bundle["bodies"]:
                    report("sdist-build-config-missing", "Modern source package lacks an inspectable pyproject.toml.")
                    continue
                project = tomllib.loads(bundle["bodies"][pyproject]).get("project", {})
                if not isinstance(project, dict):
                    raise ValueError
                if "name" in project and canonicalize_name(project["name"]) != name or "version" in project and Version(project["version"]) != version:
                    raise ValueError("Project and source metadata disagree")
                dynamic = sorted({field.strip().lower() for value in message.get_all("Dynamic", []) for field in value.split(",")})
                if set(dynamic) & {"name", "version", "metadata-version"}:
                    raise ValueError("Source identity cannot be dynamic")
                requires_python = message.get_all("Requires-Python", [])
                if len(requires_python) > 1:
                    raise ValueError
                if requires_python:
                    SpecifierSet(requires_python[0])
                requirements = message.get_all("Requires-Dist", [])
                if len(requirements) > 1000:
                    raise ValueError("Source dependency budget exceeded")
                for requirement in requirements:
                    Requirement(requirement)
                for license_file in message.get_all("License-File", []):
                    target = include_path(metadata_path, license_file)
                    if not target.startswith(prefix + root + "/") or target not in files:
                        report("sdist-license-missing", "Declared source license file is unsafe or absent from the archive.")
                        raise ValueError("Missing source license")
                row.update(name=name, version=str(version), metadata_valid=True, metadata_version=metadata_version,
                           dynamic_fields=dynamic, dependency_count=len(requirements))
                if dynamic:
                    report("sdist-dynamic-metadata", "Source metadata declares fields that may change when a wheel is built.", "MEDIUM")
            report("source-package-build-required", "Source artifact installation requires a build step that this static scanner did not execute.", cap="process")
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
            report("crate-metadata-invalid" if crate else "sdist-metadata-invalid", "Source package identity, headers, layout, or build metadata could not be fully verified.")
    return {"sdists": sdists, "crates": crates}


def verify_source_artifacts(bundle, source_packages, dependencies, add):
    bindings = []
    requirements = dependencies["requirements_graph"]["requirements"]
    crate_pins = [pin for graph in dependencies.get("cargo", []) for pin in graph.get("artifact_pins", [])]
    directories = {(archive_scope(root), str(PurePosixPath(root.rsplit("!/", 1)[-1]).parent))
                   for record in [*requirements, *crate_pins] for root in record.get("roots", [record["path"]])}
    def owner(path):
        scope, relative = archive_scope(path), path.rsplit("!/", 1)[-1]
        matches = [directory for archive, directory in directories if archive == scope and directory != "." and relative.startswith(directory + "/")]
        return max(matches, key=len) if matches else None
    work = 0
    for kind, packages in source_packages.items():
        for package in packages:
            if not package["metadata_valid"]:
                continue
            records = requirements if kind == "sdists" else crate_pins
            for record in records:
                work += 1
                if work > 100000:
                    add("source-package-limit", "HIGH", "artifact-integrity", package["path"], detail="Source artifact comparison budget exceeded.", include_snippet=False)
                    return {"bindings": bindings, "complete": False}
                source = record["path"]
                if archive_scope(source) != archive_scope(package["path"]) or record["name"] != package["name"] or record.get("version") is None:
                    continue
                parents = {str(PurePosixPath(root.rsplit("!/", 1)[-1]).parent) for root in record.get("roots", [source])}
                if owner(package["path"]) is not None and owner(package["path"]) not in parents:
                    continue
                different = Version(record["version"]) != Version(package["version"]) if kind == "sdists" else record["version"] != package["version"]
                if different:
                    continue
                pins = record.get("hashes", []) if kind == "sdists" else ["sha256:" + record["checksum"]]
                supported = [pin.split(":", 1) for pin in pins if isinstance(pin, str) and re.fullmatch(r"(?:sha256:[0-9a-fA-F]{64}|sha384:[0-9a-fA-F]{96}|sha512:[0-9a-fA-F]{128})", pin)]
                if not supported:
                    continue
                status = "matched" if any(package["artifact_hashes"].get(algorithm) == digest.lower() for algorithm, digest in supported) else "mismatch"
                bindings.append({"artifact": package["path"], "declaration": source, "kind": kind,
                                 "name": package["name"], "version": package["version"], "status": status,
                                 "actual_sha256": package["actual_sha256"]})
                if status != "matched":
                    add("source-artifact-pin-mismatch", "CRITICAL", "artifact-integrity", package["path"],
                        detail="Supplied source-package bytes disagree with the declared hash pin.", include_snippet=False)
    supplied = {row["path"] for packages in source_packages.values() for row in packages if row["metadata_valid"]}
    bound = {row["artifact"] for row in bindings if row["status"] == "matched"}
    return {"bindings": bindings, "complete": all(row["status"] == "matched" for row in bindings),
            "supplied_artifacts": len(supplied), "bound_artifacts": len(bound), "all_source_artifacts_bound": bool(supplied) and supplied <= bound}
