"""Portable redacted evidence packages, verified without a scanner database."""
import hashlib
import io
import json
import stat
import zipfile
from pathlib import Path

from .analysis import redact_object
from .dependencies import cyclone_dx
from .exports import sarif
from .inventory import canonical, json_pairs, sha256_file

MAX_PACKAGE = 16 * 1024 * 1024
PAYLOAD_NAMES = {"report.json", "findings.sarif.json", "sbom.cdx.json", "audit-checkpoint.json"}


def create_evidence(store, scan_id, output):
    checkpoint = store.verify()
    report = store.get(scan_id)
    if "dependencies" not in report: raise ValueError("Rescan this historical assessment before creating an evidence package")
    payloads = {"report.json": canonical(redact_object(report)), "findings.sarif.json": canonical(sarif(report)), "sbom.cdx.json": canonical(cyclone_dx(report)), "audit-checkpoint.json": canonical(checkpoint)}
    if sum(map(len, payloads.values())) > MAX_PACKAGE: raise ValueError("Evidence exceeds package byte budget")
    manifest = {"version": 1, "scan_id": scan_id, "bundle_digest": report["digest"], "files": {name: {"sha256": hashlib.sha256(data).hexdigest(), "size": len(data)} for name, data in payloads.items()}}
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in sorted({**payloads, "manifest.json": canonical(manifest)}.items()): archive.writestr(name, data)
    data = stream.getvalue()
    if len(data) > MAX_PACKAGE: raise ValueError("Compressed evidence exceeds package byte budget")
    output = Path(output)
    with output.open("xb") as file: file.write(data)
    result = {"scan_id": scan_id, "path": str(output.resolve()), "sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data), "audit_head": checkpoint["head"]}
    store.event("evidence-export", result)
    return result


def verify_evidence(path, expected_sha256, expected_audit_head=None):
    path = Path(path)
    if not isinstance(expected_sha256, str) or len(expected_sha256) != 64 or any(c not in "0123456789abcdef" for c in expected_sha256):
        raise ValueError("An independently retained SHA-256 pin is required")
    with path.open("rb") as stream: archive_bytes = stream.read(MAX_PACKAGE + 1)
    if len(archive_bytes) > MAX_PACKAGE: raise ValueError("Package exceeds byte budget")
    if hashlib.sha256(archive_bytes).hexdigest() != expected_sha256: raise ValueError("Evidence archive differs from supplied SHA-256 pin")
    try: opened = zipfile.ZipFile(io.BytesIO(archive_bytes))
    except zipfile.BadZipFile as exc: raise ValueError("Invalid evidence archive") from exc
    with opened as archive:
        members = archive.infolist()
        names = [m.filename for m in members]
        if len(names) != len(set(names)) or set(names) != PAYLOAD_NAMES | {"manifest.json"}:
            raise ValueError("Unexpected, missing or duplicate evidence members")
        if sum(m.file_size for m in members) > MAX_PACKAGE or any(m.flag_bits & 1 or stat.S_ISLNK(m.external_attr >> 16) for m in members):
            raise ValueError("Encrypted, linked or oversized evidence member")
        manifest = json.loads(archive.read("manifest.json"), object_pairs_hook=json_pairs)
        if manifest.get("version") != 1 or set(manifest.get("files", {})) != PAYLOAD_NAMES:
            raise ValueError("Unsupported evidence manifest")
        decoded = {}
        for name in sorted(PAYLOAD_NAMES):
            data = archive.read(name)
            if manifest["files"][name] != {"sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}:
                raise ValueError("Evidence member digest mismatch: " + name)
            decoded[name] = json.loads(data, object_pairs_hook=json_pairs)
    report, checkpoint = decoded["report.json"], decoded["audit-checkpoint.json"]
    if report["id"] != manifest["scan_id"] or report["digest"] != manifest["bundle_digest"]:
        raise ValueError("Evidence report identity mismatch")
    if decoded["findings.sarif.json"] != sarif(report) or decoded["sbom.cdx.json"] != cyclone_dx(report):
        raise ValueError("Evidence exports disagree with the included assessment")
    if expected_audit_head and checkpoint["head"] != expected_audit_head: raise ValueError("Audit checkpoint differs from retained head")
    return {"valid": True, "scan_id": report["id"], "bundle_digest": report["digest"], "sha256": expected_sha256, "audit_head": checkpoint["head"], "verdict": report["verdict"], "authentication": "Integrity relative to supplied pin; no publisher identity or raw-source safety claim"}
