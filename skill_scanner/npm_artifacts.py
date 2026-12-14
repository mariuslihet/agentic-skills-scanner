"""Packed npm identity, install surfaces, and actual-byte SRI verification."""

import base64
import json
import re
from pathlib import Path, PurePosixPath

from .advisories import version_key
from .artifacts import archive_scope
from .inventory import json_pairs, unsafe_member
from .pnpm import valid_integrity


NPM_BLOCKS = {"npm-packed-metadata-invalid", "npm-packed-entrypoint-missing", "npm-artifact-pin-mismatch",
              "npm-artifact-required-missing", "npm-artifact-lock-required", "npm-artifact-pin-required", "npm-artifact-limit"}
NAME = re.compile(r"(?:@[A-Za-z0-9._~-]+/)?[A-Za-z0-9._~-]+")
HOOKS = {"preinstall", "install", "postinstall", "prepare", "prepublish", "prepublishOnly", "prepack", "postpack", "publish", "postpublish"}


def inspect_npm_packages(bundle, add):
    result = []
    files = {f["path"]: f for f in bundle["files"]}
    for path in sorted(files):
        prefix, separator, member = path.rpartition("!/")
        if not separator:
            member = path
        if member != "package/package.json" or not separator and not Path(bundle["root"]).is_file():
            continue
        artifact = prefix if separator else Path(bundle["root"]).name
        row = {"path": artifact, "metadata_path": path, "metadata_valid": False,
               "name": None, "version": None, "hooks": [], "commands": []}
        result.append(row)
        if len(result) > 256:
            add("npm-artifact-limit", "HIGH", "npm-package", path, detail="Packed npm metadata exceeds its 256-package budget.", include_snippet=False)
            break
        try:
            package = json.loads(bundle["bodies"][path], object_pairs_hook=json_pairs)
            if not isinstance(package, dict) or not isinstance(package.get("name"), str) or not NAME.fullmatch(package["name"]):
                raise ValueError("Invalid packed npm identity")
            version_key("npm", package["version"])
            row.update(name=package["name"], version=package["version"], metadata_valid=True)
            scripts = package.get("scripts", {})
            if not isinstance(scripts, dict) or len(scripts) > 1000 or not all(isinstance(v, str) for v in scripts.values()):
                raise ValueError("Invalid packed scripts")
            row["hooks"] = sorted(key for key in scripts if key in HOOKS)
            for hook in row["hooks"]:
                add("npm-packed-lifecycle", "HIGH", "npm-package", path,
                    detail="Packed package declares lifecycle hook: " + hook, include_snippet=False, cap="process",
                    remediation="Review the hook and the package-manager phase that can invoke it.")
            parent = path[:-len("package.json")]
            if parent + "binding.gyp" in files and package.get("gypfile") is not False:
                add("npm-packed-native-build", "HIGH", "npm-package", path,
                    detail="Packed package supplies binding.gyp and permits npm's implicit native build behavior.", include_snippet=False, cap="process")
            bins = package.get("bin", {})
            bins = {package["name"].rsplit("/", 1)[-1]: bins} if isinstance(bins, str) else bins
            if not isinstance(bins, dict) or len(bins) > 1000:
                raise ValueError("Invalid package bin declarations")
            for command, target in bins.items():
                if (not isinstance(target, str) or "\\" in target or unsafe_member(target)
                        or "!/" in target or parent + str(PurePosixPath(target)) not in files):
                    add("npm-packed-entrypoint-missing", "HIGH", "npm-package", path,
                        detail="Packed command target is unsafe or absent from the archive.", include_snippet=False)
                    continue
                row["commands"].append(command)
                add("npm-packed-command", "MEDIUM", "npm-package", path,
                    detail="Packed package declares an executable command wrapper.", include_snippet=False, cap="process")
        except (ValueError, KeyError, TypeError, AttributeError):
            row["metadata_valid"] = False
            add("npm-packed-metadata-invalid", "HIGH", "npm-package", path,
                detail="Packed npm identity, scripts, or command metadata could not be completely inspected.", include_snippet=False)
    return result


def verify_npm_artifacts(bundle, packages, dependencies, add, required=False):
    records = []
    locks = dependencies.get("npm_artifact_pins", [])
    directories = {(archive_scope(source), str(PurePosixPath(source.rsplit("!/", 1)[-1]).parent))
                   for lock in locks for source in lock["sources"]}

    def owner(path):
        scope, relative = archive_scope(path), path.rsplit("!/", 1)[-1]
        owners = [directory for archive, directory in directories if archive == scope and directory != "."
                  and relative.startswith(directory + "/")]
        return max(owners, key=len) if owners else None
    files = {f["path"]: f for f in bundle["files"]}
    candidates = {}
    for package in packages:
        if package["metadata_valid"]:
            file = files.get(package["path"])
            if file is None and (bundle.get("container") or {}).get("path") == package["path"]:
                file = bundle["container"]
            if file:
                candidates.setdefault((archive_scope(package["path"]), package["name"], package["version"]), []).append((package, file))

    def finding(rule, path, detail, severity="HIGH"):
        add(rule, severity, "artifact-integrity", path, detail=detail, include_snippet=False,
            remediation="Supply an intact packed npm artifact matching independently trusted lockfile integrity pins.")

    if required and not locks:
        finding("npm-artifact-lock-required", "(bundle)", "npm artifact policy requires inspectable resolved npm lock entries.")
    comparisons = 0
    for component in locks:
        for source in component["sources"]:
            parent = str(PurePosixPath(source.rsplit("!/", 1)[-1]).parent)
            matches = [(package, file) for package, file in candidates.get((archive_scope(source), component["name"], component["version"]), [])
                       if owner(package["path"]) is None or owner(package["path"]) == parent]
            pins = [token for value in component["integrity"] if isinstance(value, str) for token in value.split()]
            item = {"lock": source, "name": component["name"], "version": component["version"]}
            if not matches:
                if required:
                    records.append({**item, "status": "missing"})
                    finding("npm-artifact-required-missing", source, "A locked npm package has no supplied packed artifact in its archive context.")
                continue
            if not valid_integrity(" ".join(pins)):
                records.append({**item, "status": "unpinned"})
                finding("npm-artifact-pin-required", source, "Packed artifact comparison requires well-formed SHA-2 SRI pins.")
                continue
            for package, file in matches:
                comparisons += 1
                if comparisons > 10000:
                    finding("npm-artifact-limit", source, "npm artifact comparison exceeds its 10,000-comparison budget.")
                    return {"required": required, "bindings": records, "complete": False}
                strongest = max(pin.split("-", 1)[0] for pin in pins)
                match = any(file.get(algorithm) == base64.b64decode(encoded, validate=True).hex()
                            for algorithm, encoded in (pin.split("-", 1) for pin in pins) if algorithm == strongest)
                records.append({**item, "artifact": package["path"], "actual_sha256": file["sha256"], "status": "matched" if match else "mismatch"})
                if not match:
                    finding("npm-artifact-pin-mismatch", package["path"], "Packed npm bytes disagree with the lockfile integrity pin.", "CRITICAL")
    return {"required": required, "bindings": records, "complete": bool(locks or not required) and all(row["status"] == "matched" for row in records)}
