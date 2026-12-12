"""SQLite source of truth plus a serialized hash-chain projection."""
import contextlib
import hashlib
import json
import os
import sqlite3
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

from .inventory import canonical


def utcnow(): return datetime.now(timezone.utc).isoformat()


class Store:
    def __init__(self, directory):
        self.directory = Path(directory).resolve()
        self.directory.mkdir(parents=True, exist_ok=True)
        self.db = self.directory / "scanner.sqlite3"
        self.audit = self.directory / "audit.jsonl"
        with self.connect() as c:
            c.executescript("""
            CREATE TABLE IF NOT EXISTS scans(id TEXT PRIMARY KEY, created TEXT NOT NULL, digest TEXT NOT NULL, verdict TEXT NOT NULL, severity TEXT NOT NULL, duration REAL NOT NULL, report TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS waivers(id TEXT PRIMARY KEY, digest TEXT NOT NULL, rule TEXT NOT NULL, expires TEXT NOT NULL, justification TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY, payload TEXT NOT NULL, previous TEXT NOT NULL, hash TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS advisories(digest TEXT PRIMARY KEY, id TEXT NOT NULL, imported TEXT NOT NULL, source TEXT NOT NULL, record TEXT NOT NULL);
            """)

    def connect(self):
        c = sqlite3.connect(self.db, timeout=30)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA foreign_keys=ON")
        return c

    @contextlib.contextmanager
    def locked(self):
        lock = self.directory / ".write-lock"
        deadline = time.monotonic() + 30
        while True:
            try:
                fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
                break
            except FileExistsError:
                if time.monotonic() > deadline: raise RuntimeError("Store busy or stale write lock; inspect before recovery")
                time.sleep(0.05)
        try: yield
        finally:
            os.close(fd)
            lock.unlink()

    def verify(self, *, retained_head=None):
        if retained_head is not None and (
            len(retained_head) != 64 or any(c not in "0123456789abcdef" for c in retained_head)
        ):
            raise ValueError("Retained audit head must be a lowercase SHA-256 digest")
        with self.connect() as c:
            rows = [dict(r) for r in c.execute("SELECT * FROM events ORDER BY seq")]
            scans = {r["id"]: r["report"] for r in c.execute("SELECT id,report FROM scans")}
            waivers = {r["id"]: dict(r) for r in c.execute("SELECT * FROM waivers")}
            advisories = {r["digest"]: dict(r) for r in c.execute("SELECT * FROM advisories")}
        lines = self.audit.read_bytes().splitlines() if self.audit.exists() else []
        if len(lines) != len(rows): raise ValueError("Audit record count differs from SQLite")
        prev = "0" * 64
        retained_entry = None
        for i, (row, line) in enumerate(zip(rows, lines), 1):
            event = json.loads(line)
            payload = json.loads(row["payload"])
            data = payload["data"]
            if payload["kind"] == "scan":
                raw = scans.pop(data["scan_id"], None)
                if raw is None or hashlib.sha256(raw.encode()).hexdigest() != data["report_hash"]:
                    raise ValueError("Stored assessment differs from audited report")
            elif payload["kind"] == "waiver":
                if waivers.pop(data["id"], None) != data:
                    raise ValueError("Stored waiver differs from audited decision")
            elif payload["kind"] == "advisory-import":
                row_data = advisories.pop(data["digest"], None)
                if row_data is None or hashlib.sha256(row_data["record"].encode()).hexdigest() != data["digest"] or {k: v for k, v in row_data.items() if k != "record"} != data:
                    raise ValueError("Stored advisory differs from audited import")
            expected = hashlib.sha256(canonical({"seq": i, "previous": prev, "payload": payload})).hexdigest()
            if row["seq"] != i or row["previous"] != prev or row["hash"] != expected or event != {"seq": i, "previous": prev, "payload": payload, "hash": expected}:
                raise ValueError("Audit chain integrity failure at entry " + str(i))
            prev = expected
            if expected == retained_head:
                retained_entry = i
        if scans or waivers or advisories: raise ValueError("Database contains unaudited assessments, waivers or advisories")
        result = {"valid": True, "entries": len(rows), "head": prev}
        if retained_head is not None:
            if retained_entry is None:
                raise ValueError("Retained checkpoint is absent from the verified audit chain")
            result.update(retained_head=retained_head, retained_entry=retained_entry,
                          entries_since_checkpoint=len(rows) - retained_entry)
        return result

    def event(self, kind, data, mutate=None):
        with self.locked():
            integrity = self.verify()
            payload = {"id": str(uuid.uuid4()), "created": utcnow(), "kind": kind, "data": data}
            record = {"seq": integrity["entries"] + 1, "previous": integrity["head"], "payload": payload}
            record["hash"] = hashlib.sha256(canonical(record)).hexdigest()
            # A crash between SQLite commit and append is detected; never silently repaired.
            with self.connect() as c:
                c.execute("BEGIN IMMEDIATE")
                if mutate: mutate(c)
                c.execute("INSERT INTO events VALUES(?,?,?,?)", (record["seq"], canonical(payload).decode(), record["previous"], record["hash"]))
            with self.audit.open("ab") as stream:
                stream.write(canonical(record) + b"\n")
                stream.flush()
                os.fsync(stream.fileno())
        return record

    def save(self, report):
        raw = json.dumps(report)
        self.event("scan", {"scan_id": report["id"], "digest": report["digest"], "verdict": report["verdict"], "report_hash": hashlib.sha256(raw.encode()).hexdigest()}, lambda c: c.execute("INSERT INTO scans VALUES(?,?,?,?,?,?,?)", (report["id"], report["created"], report["digest"], report["verdict"], report["severity"], report["duration_ms"], raw)))

    def list(self):
        with self.connect() as c:
            return [dict(r) for r in c.execute("SELECT id,created,digest,verdict,severity,duration,json_extract(report,'$.root') AS root FROM scans ORDER BY created DESC")]

    def get(self, scan_id):
        with self.connect() as c: row = c.execute("SELECT report FROM scans WHERE id=?", (scan_id,)).fetchone()
        if row is None: raise KeyError("Unknown scan ID")
        return json.loads(row[0])

    def waive(self, digest, rule, expires, justification):
        expiry = datetime.fromisoformat(expires)
        if expiry.tzinfo is None or expiry <= datetime.now(timezone.utc) or len(justification.strip()) < 16:
            raise ValueError("Future timezone-aware expiry and substantive justification required")
        if len(digest) != 64 or not all(c in "0123456789abcdef" for c in digest): raise ValueError("Exact SHA-256 digest required")
        records = [self.get(s["id"]) for s in self.list() if s["digest"] == digest]
        if not any(f["rule"] == rule for r in records for f in r["findings"]): raise ValueError("Rule must exist in the assessed digest")
        record = {"id": str(uuid.uuid4()), "digest": digest, "rule": rule, "expires": expiry.astimezone(timezone.utc).isoformat(), "justification": justification.strip()}
        self.event("waiver", record, lambda c: c.execute("INSERT INTO waivers VALUES(:id,:digest,:rule,:expires,:justification)", record))
        return record

    def active_waivers(self, digest):
        self.verify()
        with self.connect() as c: rows = c.execute("SELECT * FROM waivers WHERE digest=?", (digest,)).fetchall()
        return [dict(r) for r in rows if datetime.fromisoformat(r["expires"]) > datetime.now(timezone.utc)]

    def metrics(self):
        categories, severities, verdicts = {}, {}, {}
        rows = self.list()
        for row in rows:
            verdicts[row["verdict"]] = verdicts.get(row["verdict"], 0) + 1
            report = self.get(row["id"])
            for f in report["findings"]:
                categories[f["category"]] = categories.get(f["category"], 0) + 1
                severities[f["severity"]] = severities.get(f["severity"], 0) + 1
        return {"scans": len(rows), "unique_bundles": len({s["digest"] for s in rows}), "categories": categories, "severities": severities, "verdicts": verdicts, "mean_ms": round(sum(s["duration"] for s in rows) / len(rows), 2) if rows else None}
