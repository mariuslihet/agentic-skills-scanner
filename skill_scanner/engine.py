"""Deterministic policy precedence and digest-bound staging."""
import json
import os
import shutil
import tempfile
import time
import uuid
import hashlib
import importlib.metadata
import sys
import re
from pathlib import Path
from datetime import datetime, timezone

import yaml

from .analysis import analyze, redact, redact_object, WEIGHTS
from .profiles import load_profile, profile_findings
from .inventory import inventory, canonical, sha256_file
from .requirements import BLOCKING_REQUIREMENTS_RULES
from .artifacts import ARTIFACT_BLOCKS
from .dockerfiles import DOCKER_BLOCKS
from .compose import COMPOSE_BLOCKS
from .inline_scripts import INLINE_BLOCKS
from .npm_artifacts import NPM_BLOCKS
from .pipenv import PIPENV_BLOCKS
from .pylock import PYLOCK_BLOCKS
from .yarn_lock import YARN_BLOCKS
from .workflow_refs import WORKFLOW_REFERENCE_BLOCKS
from .yarn_config import YARN_CONFIG_BLOCKS
from .cargo import CARGO_BLOCKS
from .python_locks import PYTHON_LOCK_BLOCKS
from .go_modules import GO_BLOCKS
from .agent_configs import AGENT_CONFIG_BLOCKS
from .precommit import PRECOMMIT_BLOCKS
from .devcontainers import DEVCONTAINER_BLOCKS
from .uv_config import UV_CONFIG_BLOCKS
from .source_packages import SOURCE_PACKAGE_BLOCKS
from .git_lfs import LFS_BLOCKS
from .store import utcnow
from . import __version__

RANK = {"ALLOW": 0, "QUARANTINE": 1, "BLOCK": 2}
DEFAULT_POLICY = {"CRITICAL": "BLOCK", "HIGH": "QUARANTINE", "MEDIUM": "QUARANTINE", "LOW": "ALLOW"}
NON_WAIVABLE = {"path-escape", "inspection-limit", "parse-error", "unsupported-encoding", "manifest-invalid", "manifest-missing", "empty-bundle", "special-file", "archive-unreadable", "dependency-parse-error", "lock-format-unsupported", "dependency-unresolved", "lock-package-missing", "reference-path-escape", "reference-parse-error", "entrypoint-invalid", "entrypoint-missing", "reference-missing", "flow-analysis-limit"}
NON_WAIVABLE.add("mcp-config-invalid")
NON_WAIVABLE.add("workflow-config-invalid")
NON_WAIVABLE.add("wheel-entrypoint-invalid")
NON_WAIVABLE.update(BLOCKING_REQUIREMENTS_RULES)
NON_WAIVABLE.update(ARTIFACT_BLOCKS)
NON_WAIVABLE.update(DOCKER_BLOCKS | COMPOSE_BLOCKS)
NON_WAIVABLE.update(INLINE_BLOCKS)
NON_WAIVABLE.update(NPM_BLOCKS)
NON_WAIVABLE.update(PIPENV_BLOCKS)
NON_WAIVABLE.update(PYLOCK_BLOCKS)
NON_WAIVABLE.update(YARN_BLOCKS)
NON_WAIVABLE.update(WORKFLOW_REFERENCE_BLOCKS)
NON_WAIVABLE.update(YARN_CONFIG_BLOCKS)
NON_WAIVABLE.update(CARGO_BLOCKS)
NON_WAIVABLE.update(PYTHON_LOCK_BLOCKS)
NON_WAIVABLE.update(GO_BLOCKS)
NON_WAIVABLE.update(AGENT_CONFIG_BLOCKS)
NON_WAIVABLE.update(PRECOMMIT_BLOCKS | DEVCONTAINER_BLOCKS)
NON_WAIVABLE.update(UV_CONFIG_BLOCKS)
NON_WAIVABLE.update(SOURCE_PACKAGE_BLOCKS)
NON_WAIVABLE.update(LFS_BLOCKS)
NON_WAIVABLE.update({"pnpm-feature-uninspected", "pnpm-importer-path-escape"})
NON_WAIVABLE.update({"wheel-metadata-invalid", "wheel-record-invalid", "wheel-record-path-escape",
                    "wheel-record-unsupported-hash", "wheel-record-missing-file", "wheel-record-unlisted",
                    "wheel-record-mismatch"})
NON_WAIVABLE.add("package-execution-config-invalid")
NON_WAIVABLE.update({"git-config-uninspected", "git-submodule-path-escape", "git-config-include"})
NON_WAIVABLE.update({"python-install-config-invalid", "python-build-path-escape"})


def _implementation_fingerprint():
    modules = {p.name: sha256_file(p) for p in sorted(Path(__file__).parent.glob("*.py"))}
    versions = {name: importlib.metadata.version(name) for name in ("blake3", "PyYAML", "tree-sitter", "tree-sitter-javascript", "tree-sitter-bash", "cryptography", "packaging", "cffi", "pycparser")}
    return hashlib.sha256(canonical({"modules": modules, "dependencies": versions, "python": sys.version, "platform": sys.platform})).hexdigest()


_LOADED_FINGERPRINT = _implementation_fingerprint()


def scanner_fingerprint():
    current = _implementation_fingerprint()
    if current != _LOADED_FINGERPRINT:
        raise ValueError("Scanner files changed while this process was running; restart before assessment or approval")
    return current




def load_policy(path=None):
    policy = dict(DEFAULT_POLICY)
    if path:
        value = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
        if not isinstance(value, dict) or set(value) != set(policy) or any(v not in RANK for v in value.values()):
            raise ValueError("Policy must map all four severities to ALLOW/QUARANTINE/BLOCK")
        policy.update(value)
    return policy


def scan(target, store, reviewer=None, policy=None, rules_only=False, profile=None, advisories=False, signature=None, public_key=None, key_pin=None, require_local_artifacts=False, require_npm_artifacts=False, require_go_artifacts=False):
    started = time.perf_counter()
    policy = load_policy(policy)
    bundle = inventory(target)
    profile = load_profile(profile) if profile else None
    require_local_artifacts = require_local_artifacts or bool(profile and profile["configuration"].get("require_local_artifacts"))
    require_npm_artifacts = require_npm_artifacts or bool(profile and profile["configuration"].get("require_npm_artifacts"))
    require_go_artifacts = require_go_artifacts or bool(profile and profile["configuration"].get("require_go_artifacts"))
    assessment = analyze(bundle, require_local_artifacts=require_local_artifacts, require_npm_artifacts=require_npm_artifacts, require_go_artifacts=require_go_artifacts)
    def add_check(rule, detail, category, mandatory=True, **extra):
        assessment["findings"].append({"rule": rule, "detail": detail, "category": category, "mandatory": mandatory, "severity": "HIGH", "path": "(bundle)", "line": 1, "column": 1, "trace": [], "snippet": "", "node": "verification", "remediation": "Resolve this verification failure using trusted local data or a valid pinned signature.", **extra})
    if advisories:
        from .advisories import assess_dependencies
        result = assess_dependencies(store, assessment)
        assessment["advisory_check"] = result
        for item in result["findings"]:
            add_check(item["rule"], item["detail"], "advisory", item.get("mandatory", False), severity=item["severity"], path=item["path"], line=item["line"])
    elif profile and profile["configuration"].get("require_advisory_check"):
        add_check("profile-advisory-check-required", "Operator profile requires checking the local advisory database", "policy")
    if any((signature, public_key, key_pin)):
        if not all((signature, public_key, key_pin)): raise ValueError("Signature path, public key and trusted key fingerprint must be supplied together")
        from .signatures import verify_signature, require_signable
        try:
            require_signable(bundle)
            assessment["signature"] = verify_signature(bundle["sha256"], bundle["blake3"], signature, public_key, key_pin)
        except (ValueError, OSError, TypeError) as exc:
            assessment["signature"] = {"status": "invalid", "reason": str(exc)[:200]}
            add_check("signature-invalid", "Detached signature check failed: " + str(exc)[:200], "signature")
    elif profile and profile["configuration"].get("require_signature"):
        add_check("signature-required", "Operator profile requires a detached signature from a pinned signer", "signature")
    if profile and profile["configuration"].get("trusted_signers") and assessment.get("signature", {}).get("status") == "verified" and assessment["signature"]["key_id"] not in profile["configuration"]["trusted_signers"]:
        add_check("signature-signer-denied", "Verified signature uses a signer outside the operator's trusted pins", "signature")
    if profile: assessment["findings"].extend(profile_findings(bundle, assessment, profile))
    waivers = store.active_waivers(bundle["sha256"])
    waived = {w["rule"] for w in waivers}
    if reviewer:
        ai = reviewer.review(bundle, assessment)
    elif rules_only:
        ai = {"status": "not_requested", "reason": "Explicit rules-only scan"}
    else:
        ai = {"status": "unavailable", "verdict": "QUARANTINE", "reason": "GPU reviewer not configured"}
    offload = re.fullmatch(r"offloaded (\d+)/(\d+) layers to GPU", ai.get("gpu_evidence", ""))
    gpu_confirmed = ai.get("status") == "completed" and ai.get("backend") == "llama-cuda" and offload and int(offload[1]) == int(offload[2]) == ai.get("gpu_layers", 0) and ai.get("gpu_layers", 0) > 0
    if profile and profile["configuration"].get("require_gpu_review") and not gpu_confirmed:
        assessment["findings"].append({"rule": "profile-gpu-review-required", "path": "(bundle)", "line": 1, "column": 1, "severity": "HIGH", "category": "policy", "detail": "Operator profile requires a completed, verified GPU review", "mandatory": True, "trace": [], "snippet": "", "node": "profile", "remediation": "Run with the verified local CUDA reviewer; static-only or failed review cannot satisfy this profile."})
    static = "ALLOW"
    for f in assessment["findings"]:
        f["waived"] = f["rule"] in waived and f["rule"] not in NON_WAIVABLE and f["severity"] != "CRITICAL" and not f.get("mandatory")
        if not f["waived"]:
            decision = "BLOCK" if f["rule"] in NON_WAIVABLE or f.get("mandatory") else policy[f["severity"]]
            static = max(static, decision, key=RANK.get)
    assessment["findings"].sort(key=lambda f: (f["path"], f["line"], f["column"], f["rule"], f["detail"]))
    assessment["score"] = min(100, sum(WEIGHTS[f["severity"]] for f in assessment["findings"]))
    assessment["severity"] = max((f["severity"] for f in assessment["findings"]), key=WEIGHTS.get, default="LOW")
    verdict = max(static, ai.get("verdict", "ALLOW"), key=RANK.get)
    report = {"id": str(uuid.uuid4()), "assessment_id": "sha256:" + bundle["sha256"], "created": utcnow(), "root": str(Path(target).resolve()), "digest": bundle["sha256"], "blake3": bundle["blake3"], "container": bundle.get("container"), "files": bundle["files"], **assessment, "policy": policy, "static_verdict": static, "verdict": verdict, "ai": ai, "waivers": waivers, "duration_ms": round((time.perf_counter() - started) * 1000, 2), "coverage": {"file_count": len(bundle["files"]), "text_count": len(bundle["bodies"]), "complete": not any(f["rule"] in NON_WAIVABLE for f in assessment["findings"])}}
    report["scanner_fingerprint"] = scanner_fingerprint()
    report["scanner_version"] = __version__
    if profile: report["profile"] = profile
    # Redact all outward-facing fields, including model explanations and manifest metadata.
    report = redact_object(report)
    store.save(report)
    return report


def compare(before, after):
    a = {f["path"]: f["sha256"] for f in before["files"]}
    b = {f["path"]: f["sha256"] for f in after["files"]}
    return {"before": before["digest"], "after": after["digest"], "added": sorted(b.keys() - a.keys()), "removed": sorted(a.keys() - b.keys()), "changed": sorted(p for p in a.keys() & b.keys() if a[p] != b[p]), "new_permissions": sorted(set(after["permissions"]["declared"]) - set(before["permissions"]["declared"])), "new_rules": sorted({f["rule"] for f in after["findings"]} - {f["rule"] for f in before["findings"]})}


def stage(report, store, destination, install=False):
    store.verify()
    if store.get(report["id"]) != report: raise ValueError("Staging requires the exact audited assessment")
    if install and report["verdict"] != "ALLOW": raise ValueError("Install gate denied: " + report["verdict"])
    if install and report.get("signature", {}).get("expires") and datetime.fromisoformat(report["signature"]["expires"]) <= datetime.now(timezone.utc):
        raise ValueError("Install gate denied: bundle signature expired after assessment")
    if install and report.get("advisory_check", {}).get("snapshot"):
        from .advisories import advisory_snapshot
        if report["advisory_check"]["snapshot"] != advisory_snapshot(store): raise ValueError("Install gate denied: advisory data changed after assessment")
    source = Path(report["root"]).resolve(strict=True)
    parent = Path(destination).absolute()
    # All ancestors must be regular directories, never reparse points.
    from .inventory import linklike
    for part in [parent, *parent.parents]:
        if part.exists() and linklike(part): raise ValueError("Staging destination has a symlink/reparse ancestor")
    parent = parent.resolve()
    if parent == source or parent.is_relative_to(source) or source.is_relative_to(parent):
        raise ValueError("Source and staging directories must be disjoint")
    parent.mkdir(parents=True, exist_ok=True)
    if inventory(source)["sha256"] != report["digest"]: raise ValueError("Bundle changed since assessment")
    name = source.name + "-" + report["id"]
    target = parent / name
    with store.locked():
        if target.exists(): raise ValueError("Destination already exists")
        temp = Path(tempfile.mkdtemp(prefix=".pending-", dir=parent))
        try:
            payload = temp / source.name
            if source.is_dir():
                # Never follow links, including links introduced after the scan.
                shutil.copytree(source, payload, symlinks=True)
            else: shutil.copy2(source, payload)
            if inventory(payload)["sha256"] != report["digest"]: raise ValueError("Snapshot differs from assessed bundle")
            (temp / "assessment.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
            os.rename(temp, target)
        except Exception:
            # Only the freshly created, verified temporary directory is removed.
            if temp.exists() and temp.parent == parent and temp.name.startswith(".pending-"): shutil.rmtree(temp)
            raise
    store.event("install" if install else "quarantine", {"scan_id": report["id"], "digest": report["digest"], "destination": str(target), "source_preserved": True})
    return {"destination": str(target), "payload": str(target / source.name), "source_preserved": True}
