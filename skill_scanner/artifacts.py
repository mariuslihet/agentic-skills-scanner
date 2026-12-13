"""Bind supplied wheel bytes to local, explicit requirements hash pins."""

from packaging.version import Version
from pathlib import PurePosixPath


ARTIFACT_BLOCKS = {"artifact-pin-mismatch", "artifact-required-missing", "artifact-pin-required",
                   "artifact-requirements-missing", "artifact-verification-limit"}


def archive_scope(path):
    prefix, separator, _ = path.rpartition("!/")
    return prefix if separator else ""


def verify_artifacts(bundle, wheels, requirements, add, required=False):
    files = {f["path"]: f for f in bundle["files"]}
    root_directories = set()
    for requirement in requirements:
        for root in requirement.get("roots", [requirement["path"]]):
            scope = archive_scope(root)
            relative = root.rsplit("!/", 1)[-1]
            directory = str(PurePosixPath(relative).parent)
            root_directories.add((scope, "" if directory == "." else directory))

    def owner(path):
        scope, relative = archive_scope(path), path.rsplit("!/", 1)[-1]
        directories = [directory for archive, directory in root_directories
                       if archive == scope and directory and relative.startswith(directory + "/")]
        return max(directories, key=len) if directories else None
    candidates = {}
    for wheel in wheels:
        if wheel["record_status"] != "verified" or not wheel["metadata_valid"]:
            continue
        file = files.get(wheel["path"])
        if file is None and wheel["path"] == (bundle.get("container") or {}).get("path"):
            file = bundle["container"]
        if file:
            identity = (archive_scope(wheel["path"]), wheel["name"], Version(wheel["version"]))
            candidates.setdefault(identity, []).append((wheel, file))
    results = []
    owners = {wheel["path"]: owner(wheel["path"]) for group in candidates.values() for wheel, _ in group}

    def finding(rule, item, detail, severity="HIGH"):
        add(rule, severity, "artifact-integrity", item.get("path", "(bundle)"), item.get("line", 1),
            detail=detail, include_snippet=False, node="artifact-pin",
            remediation="Supply a verified wheel matching independently trusted requirements hashes.")

    if required and not requirements:
        finding("artifact-requirements-missing", {}, "Local artifact verification requires inspectable installation requirements.")
    comparisons = 0
    for item in requirements:
        record = {"requirement": item["path"], "line": item["line"], "name": item["name"],
                  "version": item["version"], "marker": item["marker"]}
        if item["version"] is None or item["direct"] or not item["hashes"]:
            if required:
                results.append({**record, "status": "unpinned"})
                finding("artifact-pin-required", item, "Local artifact policy requires exact versions and per-requirement SHA-2 hashes.")
            continue
        root_parents = {str(PurePosixPath(root.rsplit("!/", 1)[-1]).parent)
                        for root in item.get("roots", [item["path"]])}
        matching = [(wheel, file) for wheel, file in candidates.get((archive_scope(item["path"]), item["name"], Version(item["version"])), [])
                    if owners[wheel["path"]] is None or owners[wheel["path"]] in root_parents]
        if not matching:
            if required:
                results.append({**record, "status": "missing"})
                finding("artifact-required-missing", item, "No verified wheel supplies a pinned requirement in the same archive context.")
            continue
        for wheel, file in matching:
            comparisons += 1
            if comparisons > 10000:
                finding("artifact-verification-limit", item, "Artifact verification exceeded its 10,000-comparison budget.")
                return {"required": required, "bindings": results, "complete": False}
            matched = any(file.get(algorithm) == digest for algorithm, digest in
                          (pin.split(":", 1) for pin in item["hashes"]))
            results.append({**record, "artifact": wheel["path"], "status": "matched" if matched else "mismatch",
                            "actual_sha256": file["sha256"]})
            if not matched:
                finding("artifact-pin-mismatch", {"path": wheel["path"]},
                        "Supplied wheel bytes do not match any permitted hash for its pinned requirement.", "CRITICAL")
    return {"required": required, "bindings": results,
            "complete": not any(row["status"] != "matched" for row in results) and bool(requirements or not required)}
