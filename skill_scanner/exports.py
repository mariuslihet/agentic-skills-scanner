"""Machine-readable exports from audited assessments, with no synthetic findings."""
from urllib.parse import quote


def sarif(report):
    rule_ids = sorted({f["rule"] for f in report["findings"]})
    rules = [{"id": rule, "shortDescription": {"text": rule.replace("-", " ")}, "help": {"text": next(f["remediation"] for f in report["findings"] if f["rule"] == rule)}} for rule in rule_ids]
    results = []
    for f in report["findings"]:
        result = {"ruleId": f["rule"], "ruleIndex": rule_ids.index(f["rule"]), "level": {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}[f["severity"]], "message": {"text": f["detail"] or f["rule"]}, "properties": {"severity": f["severity"], "category": f["category"], "virtualArchivePath": "!/" in f["path"]}}
        if not f["path"].startswith("("):
            result["locations"] = [{"physicalLocation": {"artifactLocation": {"uri": quote(f["path"].replace("\\", "/"), safe="/!")}, "region": {"startLine": max(1, f["line"]), "startColumn": max(1, f["column"]), "snippet": {"text": f["snippet"]}}}}]
        if f.get("waived"):
            result["suppressions"] = [{"kind": "external", "status": "accepted", "justification": "Active digest-bound operator waiver recorded in assessment"}]
        if f["trace"]:
            locations = [{"location": {"physicalLocation": {"artifactLocation": {"uri": quote(t["path"], safe="/!")}, "region": {"startLine": max(1, t["line"])}}, "message": {"text": t["reason"]}}} for t in f["trace"]]
            if result.get("locations"): locations.append({"location": result["locations"][0]})
            result["codeFlows"] = [{"threadFlows": [{"locations": locations}]}]
        results.append(result)
    return {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "runs": [{"tool": {"driver": {"name": "Sentinel skill supply-chain scanner", "semanticVersion": report.get("scanner_version", "0.2.0"), "rules": rules}}, "automationDetails": {"id": "skill-scan/" + report["id"]}, "properties": {"bundleDigest": report["digest"], "verdict": report["verdict"], "ruleVersion": report["rule_version"]}, "results": results}]}
