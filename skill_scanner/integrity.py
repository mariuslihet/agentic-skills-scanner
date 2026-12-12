"""Recheck live files and staged snapshots against audited scan records."""

import json
from pathlib import Path

from .analysis import redact_object
from .inventory import inventory, json_pairs, linklike


OMITTED_CONTENT = {"inspection-limit", "path-escape", "archive-unreadable", "special-file"}


def _check_content(report, path):
    current = inventory(path)
    expected_files = {f["path"]: f["sha256"] for f in report["files"]}
    current_files = {f["path"]: f["sha256"] for f in redact_object(current["files"])}
    original_digest = report["digest"]
    current_digest = current["sha256"]
    omitted = sorted({i["rule"] for i in current["issues"] if i["rule"] in OMITTED_CONTENT})
    return {
        "scan_id": report["id"],
        "expected_digest": original_digest,
        "current_digest": current_digest,
        "matches": current_digest == original_digest and not omitted,
        "added": sorted(current_files.keys() - expected_files.keys()),
        "removed": sorted(expected_files.keys() - current_files.keys()),
        "changed": sorted(name for name in current_files.keys() & expected_files.keys()
                          if current_files[name] != expected_files[name]),
        "inspection_gaps": omitted,
    }


def check_drift(store, scan_id, path):
    store.verify()
    report = store.get(scan_id)
    return _check_content(report, report["root"] if path is None else path)


def verify_snapshot(store, path):
    """Resolve the snapshot from its audited event, never from its local metadata."""
    store.verify()
    target = Path(path).absolute()
    if linklike(target) or not target.is_dir():
        raise ValueError("Expected a regular staging directory")
    target = target.resolve(strict=True)
    event = None
    with store.connect() as connection:
        rows = connection.execute(
            "SELECT payload FROM events WHERE json_extract(payload,'$.kind') IN ('install','quarantine') ORDER BY seq DESC"
        )
        for row in rows:
            candidate = json.loads(row[0])
            if Path(candidate["data"]["destination"]) == target:
                event = candidate
                break
    if event is None:
        raise ValueError("No audited staging event matches this directory")

    data = event["data"]
    report = store.get(data["scan_id"])
    if data["digest"] != report["digest"]:
        raise ValueError("Staging event and assessment digests disagree")
    payload_name = Path(report["root"]).name
    expected_entries = {payload_name, "assessment.json"}
    if len(expected_entries) != 2 or {entry.name for entry in target.iterdir()} != expected_entries:
        raise ValueError("Snapshot has missing or unexpected top-level entries")
    metadata = target / "assessment.json"
    if linklike(metadata) or not metadata.is_file():
        raise ValueError("Expected a regular assessment.json file")
    # Bound reads by the size of the pretty-printed metadata written by stage().
    limit = len(json.dumps(report, indent=2).encode("utf-8")) * 2 + 1
    with metadata.open("rb") as stream:
        local_report = stream.read(limit)
    if len(local_report) == limit or json.loads(local_report, object_pairs_hook=json_pairs) != report:
        raise ValueError("Snapshot metadata differs from the audited assessment")
    result = _check_content(report, target / payload_name)
    result.update(stage=event["kind"], event_id=event["id"])
    return result
