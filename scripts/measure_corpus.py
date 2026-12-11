"""Measure distinct real installed bundles; no seeded history or generated findings."""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / ".deps")]
from skill_scanner.engine import scan
from skill_scanner.gpu import GPUReviewer
from skill_scanner.inventory import discover, sha256_file
from skill_scanner.store import Store

if len(sys.argv) != 2: raise SystemExit("Usage: measure_corpus.py <installed skills directory>")
store = Store(ROOT / "data")
if store.list(): raise SystemExit("Measurement requires an empty history; existing history is preserved")
reviewer = GPUReviewer(ROOT / "models/local-gpu.json")
reports = []
try:
    for path in discover(sys.argv[1]):
        use_gpu = Path(path).name == "terminal-ops"
        r = scan(path, store, reviewer if use_gpu else None, rules_only=not use_gpu)
        reports.append(r)
    metrics = store.metrics()
    durations = sorted(r["duration_ms"] for r in reports if r["ai"]["status"] == "not_requested")
    gpu = [r for r in reports if r["ai"]["status"] == "completed"]
    result = {"created": reports[-1]["created"], "corpus_root": str(Path(sys.argv[1]).resolve()), "metrics": metrics, "static_scan_median_ms": durations[len(durations)//2], "static_scan_p95_ms": durations[min(len(durations)-1,int(len(durations)*.95))], "gpu_reviews": [{"scan_id": r["id"], "digest": r["digest"], **r["ai"]} for r in gpu], "audit": store.verify(), "ground_truth_labels": "Unavailable; detection rate and false-positive rate are not claimed", "notes": "Each discovered installed bundle scanned once. All records measured from disk. GPU review is fresh local inference."}
    (ROOT / "docs").mkdir(exist_ok=True)
    (ROOT / "docs/measurements.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result, indent=2))
finally: reviewer.close()
