"""Security regression gate between audited baseline and freshly scanned version."""
from .engine import compare, scanner_fingerprint


def upgrade_decision(store, baseline_id, current_id):
    store.verify()
    before, after = store.get(baseline_id), store.get(current_id)
    reasons = []
    if after.get("scanner_fingerprint") != scanner_fingerprint():
        reasons.append({"kind": "candidate-assessment-stale", "detail": "Candidate must be rescanned with the current scanner implementation"})
    if before.get("scanner_fingerprint") != after.get("scanner_fingerprint"):
        reasons.append({"kind": "baseline-assessment-stale", "detail": "Baseline and candidate must use the same scanner implementation"})
    if before["verdict"] != "ALLOW": reasons.append({"kind": "baseline-not-allowed", "detail": "Upgrade baseline must be an ALLOW assessment"})
    if after["verdict"] != "ALLOW": reasons.append({"kind": "candidate-not-allowed", "detail": "Candidate scanner verdict: " + after["verdict"]})
    for key in ("dependencies", "references", "endpoints"):
        if key not in before or key not in after:
            reasons.append({"kind": "baseline-coverage-missing", "detail": "Rescan both versions with support for " + key})
    for key in ("observed", "declared"):
        added = sorted(set(after["permissions"][key]) - set(before["permissions"][key]))
        if added: reasons.append({"kind": "capabilities-added", "detail": key, "values": added})
    hosts = lambda r: {e["host"] for e in r.get("endpoints", [])}
    added_hosts = sorted(hosts(after) - hosts(before))
    if added_hosts: reasons.append({"kind": "egress-added", "values": added_hosts})
    def deps(report):
        return {(c["ecosystem"], c["name"], c["version"], c["resolved"]) for c in report.get("dependencies", {}).get("components", [])}
    added_deps = deps(after) - deps(before)
    if added_deps:
        reasons.append({"kind": "dependencies-added-or-updated", "values": [list(v) for v in sorted(added_deps, key=str)]})
    entries = lambda r: {(e["manifest"], e["declared"], e["target"]) for e in r.get("references", {}).get("entrypoints", [])}
    added_entries = entries(after) - entries(before)
    if added_entries: reasons.append({"kind": "entrypoints-added-or-changed", "values": [list(v) for v in sorted(added_entries, key=str)]})
    def severe(report):
        return {(f["rule"], f["path"], f["snippet"]) for f in report["findings"] if f["severity"] in {"HIGH", "CRITICAL"} and not f.get("waived")}
    added_findings = severe(after) - severe(before)
    if added_findings: reasons.append({"kind": "severe-findings-added", "values": [{"rule": r, "path": p} for r, p, _ in sorted(added_findings)]})
    if before["policy"] != after["policy"] or before.get("profile", {}).get("sha256") != after.get("profile", {}).get("sha256"):
        reasons.append({"kind": "operator-policy-changed", "detail": "Candidate was assessed under a different operator policy"})
    if before.get("signature", {}).get("key_id") != after.get("signature", {}).get("key_id"):
        reasons.append({"kind": "signer-assurance-changed", "detail": "Candidate signer differs or the baseline signature assurance was removed"})
    if before.get("advisory_check", {}).get("snapshot") != after.get("advisory_check", {}).get("snapshot"):
        reasons.append({"kind": "advisory-snapshot-changed", "detail": "Assess both versions against the same local advisory snapshot"})
    result = {"baseline_id": baseline_id, "scan_id": current_id, "baseline_digest": before["digest"], "candidate_digest": after["digest"], "verdict": "BLOCK" if reasons else "ALLOW", "regressions": reasons, "diff": compare(before, after)}
    store.event("upgrade-check", result)
    return result
