"""Opt-in real inference tests: SKILL_SCANNER_GPU=1. Never substitutes a model."""
import json
import os
from pathlib import Path

import pytest

from skill_scanner.analysis import analyze
from skill_scanner.engine import scan
from skill_scanner.gpu import GPUReviewer, verify_manifest
from skill_scanner.inventory import inventory
from skill_scanner.store import Store

ROOT = Path(__file__).resolve().parents[1]


def test_real_model_digest_rejection(tmp_path):
    manifest = json.loads((ROOT / "models/local-gpu.json").read_text())
    first = next(iter(manifest["files"]))
    manifest["files"][first] = "0" * 64
    path = tmp_path / "changed-pin.json"
    path.write_text(json.dumps(manifest))
    with pytest.raises(ValueError, match="digest mismatch"): verify_manifest(path)


@pytest.mark.gpu
@pytest.mark.skipif(os.environ.get("SKILL_SCANNER_GPU") != "1", reason="Set SKILL_SCANNER_GPU=1 for real CUDA execution")
def test_real_gpu_inference_timeout_and_precedence(installed, tmp_path):
    reviewer = GPUReviewer(ROOT / "models/local-gpu.json")
    try:
        clean = scan(installed / "terminal-ops", Store(tmp_path / "completed"), reviewer, profile=ROOT / "profiles/gpu-review.yaml")
        assert clean["ai"]["status"] == "completed", clean["ai"]
        assert clean["ai"]["gpu_layers"] == 29
        assert "29/29" in clean["ai"]["gpu_evidence"]
        assert clean["ai"]["usage"]["completion_tokens"] > 0
        assert clean["ai"]["inference_ms"] > 0
        assert not any(f["rule"] == "profile-gpu-review-required" for f in clean["findings"])
        # A real wall-clock timer terminates this actual model process.
        reviewer.timeout = .001
        timed = scan(installed / "terminal-ops", Store(tmp_path / "timeout"), reviewer)
        assert timed["ai"]["status"] == "unavailable"
        assert timed["verdict"] == "QUARANTINE"
    finally: reviewer.close()
