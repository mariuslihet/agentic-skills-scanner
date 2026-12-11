"""Explicit, expiring operator approvals and revocable pre-load integrity decisions."""
import json
from datetime import datetime, timezone

from .analysis import redact
from .engine import scanner_fingerprint
from .inventory import inventory


def approvals(store):
    store.verify()
    with store.connect() as c:
        events = [json.loads(row[0]) for row in c.execute("SELECT payload FROM events ORDER BY seq")]
    records = {}
    for event in events:
        if event["kind"] == "approval":
            records[event["id"]] = {"id": event["id"], **event["data"], "created": event["created"], "revoked": False}
        elif event["kind"] == "approval-revoked" and event["data"]["approval_id"] in records:
            records[event["data"]["approval_id"]].update(revoked=True, revocation_reason=event["data"]["reason"])
    return list(records.values())


def approve(store, scan_id, expires, justification):
    store.verify()
    report = store.get(scan_id)
    expiry = datetime.fromisoformat(expires)
    if expiry.tzinfo is None or expiry <= datetime.now(timezone.utc):
        raise ValueError("Approval expiry must be in the future with an explicit timezone")
    if len(justification.strip()) < 16: raise ValueError("Substantive approval justification required")
    if report["verdict"] != "ALLOW" or not report["coverage"]["complete"]:
        raise ValueError("Only complete ALLOW assessments can be approved")
    if report.get("scanner_fingerprint") != scanner_fingerprint():
        raise ValueError("Assessment predates the current scanner; rescan before approving")
    signature_expiry = report.get("signature", {}).get("expires")
    if signature_expiry and datetime.fromisoformat(signature_expiry) <= datetime.now(timezone.utc):
        raise ValueError("Bundle signature expired; rescan before approving")
    snapshot = report.get("advisory_check", {}).get("snapshot")
    if snapshot:
        from .advisories import advisory_snapshot
        if snapshot != advisory_snapshot(store): raise ValueError("Advisory database changed; rescan before approving")
    active = {w["id"] for w in store.active_waivers(report["digest"])}
    required = {w["id"] for w in report["waivers"] if any(f.get("waived") and f["rule"] == w["rule"] for f in report["findings"])}
    if not required <= active: raise ValueError("Assessment relies on expired waivers; rescan before approving")
    if inventory(report["root"])["sha256"] != report["digest"]:
        raise ValueError("Bundle changed since assessment")
    data = {"scan_id": scan_id, "digest": report["digest"], "scanner_fingerprint": report["scanner_fingerprint"], "expires": expiry.astimezone(timezone.utc).isoformat(), "justification": redact(justification.strip()), "required_waivers": sorted(required), "review_mode": "gpu" if report["ai"]["status"] == "completed" else "rules-only"}
    if signature_expiry: data["signature_expires"] = signature_expiry
    if snapshot: data["advisory_snapshot"] = snapshot
    event = store.event("approval", data)
    return {"id": event["payload"]["id"], **data}


def revoke(store, approval_id, reason):
    if len(reason.strip()) < 16: raise ValueError("Substantive revocation reason required")
    record = next((r for r in approvals(store) if r["id"] == approval_id), None)
    if record is None: raise ValueError("Unknown approval")
    if record["revoked"]: raise ValueError("Approval already revoked")
    store.event("approval-revoked", {"approval_id": approval_id, "reason": redact(reason.strip())})
    return {"approval_id": approval_id, "revoked": True}


def verify_load(store, target, approval_id):
    record = next((r for r in approvals(store) if r["id"] == approval_id), None)
    reasons = []
    digest = None
    if record is None: reasons.append("Unknown approval")
    else:
        if record["revoked"]: reasons.append("Approval revoked")
        if datetime.fromisoformat(record["expires"]) <= datetime.now(timezone.utc): reasons.append("Approval expired")
        if record.get("signature_expires") and datetime.fromisoformat(record["signature_expires"]) <= datetime.now(timezone.utc): reasons.append("Bundle signature expired")
        if record.get("advisory_snapshot"):
            from .advisories import advisory_snapshot
            if record["advisory_snapshot"] != advisory_snapshot(store): reasons.append("Advisory database changed; rescan required")
        if record["scanner_fingerprint"] != scanner_fingerprint(): reasons.append("Scanner implementation or parser dependencies changed; rescan and approve again")
        active = {w["id"] for w in store.active_waivers(record["digest"])}
        if not set(record["required_waivers"]) <= active: reasons.append("Required waiver expired")
        try:
            digest = inventory(target)["sha256"]
            if digest != record["digest"]: reasons.append("Bundle content differs from approved digest")
        except (OSError, ValueError) as exc:
            reasons.append("Bundle cannot be inspected: " + type(exc).__name__)
    result = {"approval_id": approval_id, "digest": digest, "verdict": "BLOCK" if reasons else "ALLOW", "reasons": reasons}
    store.event("pre-load-check", result)
    return result
