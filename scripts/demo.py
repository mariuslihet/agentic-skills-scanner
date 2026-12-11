"""Reproduce a real archive traversal attack using an installed skill's bytes."""
import json
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / ".deps")]
from skill_scanner.engine import scan, stage
from skill_scanner.store import Store

if len(sys.argv) != 3:
    raise SystemExit("Usage: demo.py <existing SKILL.md> <new output directory>")
source = Path(sys.argv[1]).resolve(strict=True)
output = Path(sys.argv[2]).resolve()
output.mkdir(parents=True, exist_ok=False)
archive = output / "traversal-bundle.zip"
with zipfile.ZipFile(archive, "w") as z:
    z.write(source, "SKILL.md")
    z.write(source, "../active-skills/SKILL.md")
with zipfile.ZipFile(archive) as z:
    naive = {"zip_opens": True, "has_skill_manifest": "SKILL.md" in z.namelist(), "members": z.namelist()}
store = Store(output / "history")
report = scan(archive, store, rules_only=True)
assert report["verdict"] == "BLOCK"
held = stage(report, store, output / "quarantine")
result = {"input": str(source), "naive_inspection": naive, "scanner_verdict": report["verdict"], "rules": sorted({f["rule"] for f in report["findings"]}), "quarantine": held, "audit": store.verify()}
(output / "result.json").write_text(json.dumps(result, indent=2))
print(json.dumps(result, indent=2))
