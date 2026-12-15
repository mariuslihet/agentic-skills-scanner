"""Local OSV-format advisory revisions and deterministic affected-version matching."""
import hashlib
import json
import re
from pathlib import Path
from datetime import datetime
from packaging.version import Version, InvalidVersion

from .inventory import canonical, json_pairs
from .store import utcnow

ECOSYSTEMS = {"pypi": "PyPI", "npm": "npm", "cargo": "crates.io", "crates.io": "crates.io", "golang": "Go", "go": "Go"}


def normalize(ecosystem, name):
    return re.sub(r"[-_.]+", "-", name).lower() if ecosystem == "PyPI" else name


def import_advisory(store, path, source=None):
    with Path(path).open("rb") as stream: raw = stream.read(1024 * 1024 + 1)
    if len(raw) > 1024 * 1024: raise ValueError("Advisory exceeds import budget")
    record = json.loads(raw, object_pairs_hook=json_pairs)
    if not isinstance(record, dict) or not isinstance(record.get("id"), str) or not re.fullmatch(r"[A-Za-z0-9._-]{3,160}", record["id"]) or not isinstance(record.get("affected"), list):
        raise ValueError("Expected an OSV advisory ID and affected package list")
    modified = datetime.fromisoformat(record.get("modified", ""))
    if modified.tzinfo is None: raise ValueError("OSV modified timestamp must include a timezone")
    if not isinstance(record.get("database_specific", {}), dict): raise ValueError("Invalid OSV database metadata")
    for affected in record["affected"]:
        if not isinstance(affected, dict): raise ValueError("Invalid OSV affected package")
        package = affected.get("package", {})
        if not isinstance(package, dict) or not isinstance(package.get("name"), str) or not isinstance(package.get("ecosystem"), str): raise ValueError("Invalid OSV package identity")
        if not isinstance(affected.get("ranges", []), list) or not isinstance(affected.get("versions", []), list): raise ValueError("Invalid OSV affected versions")
    encoded = canonical(record).decode()
    digest = hashlib.sha256(encoded.encode()).hexdigest()
    store.verify()
    with store.connect() as c:
        existing = c.execute("SELECT id FROM advisories WHERE digest=?", (digest,)).fetchone()
        latest = c.execute("SELECT record FROM advisories WHERE id=? ORDER BY imported DESC LIMIT 1", (record["id"],)).fetchone()
    if existing: return {"id": existing[0], "digest": digest, "added": False}
    if latest and datetime.fromisoformat(json.loads(latest[0])["modified"]) >= modified:
        raise ValueError("Advisory revision is stale or conflicts with the latest modified timestamp")
    from .analysis import redact
    provenance = redact(source or str(Path(path).resolve()))
    if len(provenance) > 2048 or any(ord(c) < 32 for c in provenance): raise ValueError("Invalid advisory provenance")
    data = {"id": record["id"], "digest": digest, "imported": utcnow(), "source": provenance}
    store.event("advisory-import", data, lambda c: c.execute("INSERT INTO advisories VALUES(:digest,:id,:imported,:source,:record)", {**data, "record": encoded}))
    return {**data, "added": True}


def latest_advisories(store):
    store.verify()
    with store.connect() as c: rows = [dict(r) for r in c.execute("SELECT * FROM advisories ORDER BY imported,digest")]
    latest = {}
    for row in rows: latest[row["id"]] = row
    return [latest[k] for k in sorted(latest)]


def advisory_snapshot(store):
    rows = latest_advisories(store)
    return hashlib.sha256(canonical({r["id"]: r["digest"] for r in rows})).hexdigest()


def version_key(ecosystem, version):
    if ecosystem == "PyPI": return Version(version)
    if ecosystem == "Go": version = version.removeprefix("v")
    if ecosystem not in {"npm", "crates.io", "Go"}: raise ValueError("Unsupported advisory ecosystem")
    match = re.fullmatch(r"(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?", version)
    if not match: raise ValueError("Unsupported semantic version")
    prerelease = match[4]
    if prerelease and any(s.isdigit() and len(s) > 1 and s.startswith("0") for s in prerelease.split(".")): raise ValueError("Invalid semantic prerelease identifier")
    identifiers = tuple((0, int(s)) if s.isdigit() else (1, s) for s in prerelease.split(".")) if prerelease else ()
    return (tuple(int(match[i]) for i in (1, 2, 3)), 0 if prerelease else 1, identifiers)


def affected_version(affected, ecosystem, version):
    target = version_key(ecosystem, version)
    if not affected.get("versions") and not affected.get("ranges"): return None
    if any(version_key(ecosystem, v) == target for v in affected.get("versions", [])): return True
    unknown = False
    for span in affected.get("ranges", []):
        if span.get("type") not in {"ECOSYSTEM", "SEMVER"}: unknown = True; continue
        active = False
        for event in span.get("events", []):
            if len(event) != 1: raise ValueError("Invalid OSV range event")
            kind, boundary = next(iter(event.items()))
            if kind == "introduced": active = boundary == "0" or target >= version_key(ecosystem, boundary)
            elif kind in {"fixed", "limit", "last_affected"}:
                bound = version_key(ecosystem, boundary)
                if active and (target <= bound if kind == "last_affected" else target < bound): return True
                active = False
            else: unknown = True
        if active: return True
    return None if unknown else False


def query_advisories(store, ecosystem, name, version):
    ecosystem = ECOSYSTEMS.get(ecosystem.lower(), ecosystem)
    results = []
    for row in latest_advisories(store):
        record = json.loads(row["record"])
        if record.get("withdrawn"): continue
        for affected in record["affected"]:
            package = affected["package"]
            if package["ecosystem"] != ecosystem or normalize(ecosystem, package["name"]) != normalize(ecosystem, name): continue
            try: state = affected_version(affected, ecosystem, version) if version else None
            except (ValueError, TypeError, InvalidVersion): state = None
            severity = str(record.get("database_specific", {}).get("severity", "HIGH")).upper()
            severity = "MEDIUM" if severity == "MODERATE" else severity
            if severity not in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}: severity = "HIGH"
            results.append({"id": record["id"], "record_digest": row["digest"], "source": row["source"], "severity": severity, "affected": state, "summary": str(record.get("summary", ""))[:300]})
    return {"ecosystem": ecosystem, "package": name, "version": version, "records": results, "scope": "Only locally imported records; absence of a match is not a vulnerability-free claim"}


def assess_dependencies(store, assessment):
    rows = latest_advisories(store)
    findings, packages = [], []
    if not rows:
        findings.append({"rule": "advisory-data-missing", "severity": "HIGH", "path": "(bundle)", "line": 1, "detail": "Advisory checking was requested but no local records are imported", "mandatory": True})
    for component in assessment["dependencies"]["components"]:
        query = query_advisories(store, component["ecosystem"], component["name"], component["version"])
        packages.append(query)
        for record in query["records"]:
            if record["affected"] is False: continue
            findings.append({"rule": "known-vulnerable-dependency" if record["affected"] else "advisory-version-unresolved", "severity": record["severity"] if record["affected"] else "HIGH", "path": component["sources"][0], "line": 1, "detail": f"{component['name']} {component['version'] or '(unresolved)'}: {record['id']} — {record['summary']}", "mandatory": record["affected"] is None})
    snapshot = hashlib.sha256(canonical({r["id"]: r["digest"] for r in rows})).hexdigest()
    return {"snapshot": snapshot, "records_loaded": len(rows), "packages": packages, "findings": findings}
