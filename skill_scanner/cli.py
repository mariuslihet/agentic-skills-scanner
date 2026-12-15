import argparse
import json
import sys
import os
import zipfile
from pathlib import Path

from .engine import RANK, compare, scan, stage
from .gpu import GPUReviewer
from .inventory import discover
from .store import Store

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_MODEL = ROOT / "models" / "local-gpu.json"


def parser():
    p = argparse.ArgumentParser(description="Offline skill supply-chain scanner; model inference requires verified CUDA")
    p.add_argument("--data", default=str(ROOT / "data"))
    sub = p.add_subparsers(dest="command", required=True)
    for name in ("scan", "gate", "corpus", "upgrade-gate"):
        s = sub.add_parser(name)
        s.add_argument("path")
        s.add_argument("--rules-only", action="store_true")
        s.add_argument("--require-local-artifacts", action="store_true", help="Require every installation requirement to have a hash-matching supplied wheel")
        s.add_argument("--require-npm-artifacts", action="store_true", help="Require resolved npm lock packages to have SRI-matching supplied tarballs")
        s.add_argument("--require-go-artifacts", action="store_true", help="Require Go module declarations to have h1-matching supplied ZIP and go.mod artifacts")
        s.add_argument("--model", default=str(DEFAULT_MODEL))
        s.add_argument("--timeout", type=float, default=60)
        s.add_argument("--policy")
        s.add_argument("--profile", help="Enforce a strict operator capability/egress/dependency profile")
        s.add_argument("--advisories", action="store_true", help="Match dependencies against locally imported OSV records")
        s.add_argument("--signature")
        s.add_argument("--public-key")
        s.add_argument("--key-pin", help="Independently trusted SHA-256 of raw Ed25519 public key")
        if name == "corpus":
            s.add_argument("--fail-on", choices=("QUARANTINE", "BLOCK"),
                           help="Fail CI when this run reaches the specified verdict or discovers no bundles")
        if name == "upgrade-gate": s.add_argument("--baseline", required=True, help="Audited baseline scan UUID")
        if name in {"gate", "upgrade-gate"}:
            s.add_argument("--quarantine", default=str(ROOT / "data" / "quarantine"))
            s.add_argument("--install-to")
    s = sub.add_parser("discover"); s.add_argument("path")
    sub.add_parser("history")
    sub.add_parser("metrics")
    s = sub.add_parser("verify-audit")
    s.add_argument("--retained-head", help="Require a previously retained audit checkpoint in the verified chain")
    s = sub.add_parser("check-drift", help="Compare current files to an audited assessment")
    s.add_argument("id", help="Baseline scan UUID")
    s.add_argument("--path", help="Inspect another copy instead of the original source path")
    s = sub.add_parser("verify-snapshot", help="Check an installed or quarantined copy against its staging event")
    s.add_argument("path", help="Staging directory containing the payload and assessment.json")
    s = sub.add_parser("show"); s.add_argument("id")
    s = sub.add_parser("diff"); s.add_argument("before"); s.add_argument("after")
    s = sub.add_parser("waive")
    for field in ("digest", "rule", "expires", "justification"): s.add_argument("--" + field, required=True)
    s = sub.add_parser("export", help="Export an audited report as SARIF or CycloneDX SBOM")
    s.add_argument("id")
    s.add_argument("--format", choices=("sarif", "sbom"), required=True)
    s.add_argument("--output", type=Path)
    s = sub.add_parser("approve", help="Explicitly approve an ALLOW digest for future pre-load checks")
    s.add_argument("id")
    s.add_argument("--expires", required=True)
    s.add_argument("--justification", required=True)
    sub.add_parser("approvals")
    s = sub.add_parser("revoke-approval")
    s.add_argument("id")
    s.add_argument("--reason", required=True)
    s = sub.add_parser("verify-load", help="Deny changed, expired, revoked or stale approved bundles before loading")
    s.add_argument("path")
    s.add_argument("--approval", required=True)
    s = sub.add_parser("pack-evidence", help="Create a portable, redacted assessment evidence archive")
    s.add_argument("id")
    s.add_argument("--output", type=Path, required=True)
    s = sub.add_parser("verify-evidence", help="Verify pinned evidence offline without the scanner database")
    s.add_argument("path")
    s.add_argument("--sha256", required=True)
    s.add_argument("--audit-head")
    s = sub.add_parser("import-advisory", help="Import one real local OSV JSON revision into the audited database")
    s.add_argument("path")
    s.add_argument("--source-url")
    s = sub.add_parser("query-advisories", help="Query local advisory records without network access")
    s.add_argument("--ecosystem", required=True, choices=("pypi", "npm", "cargo", "crates.io", "go", "golang"))
    s.add_argument("--package", required=True)
    s.add_argument("--version", required=True)
    s = sub.add_parser("keygen", help="Generate an encrypted Ed25519 private key and public key")
    s.add_argument("--private-key", required=True)
    s.add_argument("--public-key", required=True)
    s.add_argument("--password-env", required=True, help="Name of environment variable holding the encryption password")
    s = sub.add_parser("sign-bundle", help="Create a detached, expiring Ed25519 content attestation")
    s.add_argument("path")
    s.add_argument("--private-key", required=True)
    s.add_argument("--password-env", required=True)
    s.add_argument("--expires", required=True)
    s.add_argument("--output", required=True)
    s = sub.add_parser("verify-signature", help="Verify a bundle signature against an independently pinned public key")
    s.add_argument("path")
    s.add_argument("--signature", required=True)
    s.add_argument("--public-key", required=True)
    s.add_argument("--key-pin", required=True)
    s = sub.add_parser("serve")
    s.add_argument("--port", type=int, default=8777)
    s.add_argument("--scan-root", action="append", required=True, help="Explicit local directories the dashboard may scan")
    s.add_argument("--rules-only", action="store_true")
    s.add_argument("--model", default=str(DEFAULT_MODEL))
    return p


def main(argv=None):
    args = parser().parse_args(argv)
    reviewer = None
    try:
        if args.command == "verify-evidence":
            from .evidence import verify_evidence
            print(json.dumps(verify_evidence(args.path, args.sha256, args.audit_head), indent=2))
            return 0
        if args.command == "verify-signature":
            from .signatures import verify_bundle
            print(json.dumps(verify_bundle(args.path, args.signature, args.public_key, args.key_pin), indent=2))
            return 0
        store = Store(args.data)
        if args.command == "discover": result = discover(args.path)
        elif args.command == "history": result = store.list()
        elif args.command == "metrics": result = store.metrics()
        elif args.command == "verify-audit": result = store.verify(retained_head=args.retained_head)
        elif args.command in {"check-drift", "verify-snapshot"}:
            from .integrity import check_drift, verify_snapshot
            result = (check_drift(store, args.id, args.path) if args.command == "check-drift"
                      else verify_snapshot(store, args.path))
            print(json.dumps(result, indent=2, ensure_ascii=True))
            return 0 if result["matches"] else 3
        elif args.command == "show": result = store.get(args.id)
        elif args.command == "diff": result = compare(store.get(args.before), store.get(args.after))
        elif args.command == "waive": result = store.waive(args.digest, args.rule, args.expires, args.justification)
        elif args.command == "pack-evidence":
            from .evidence import create_evidence
            result = create_evidence(store, args.id, args.output)
        elif args.command == "import-advisory":
            from .advisories import import_advisory
            result = import_advisory(store, args.path, args.source_url)
        elif args.command == "query-advisories":
            from .advisories import query_advisories
            result = query_advisories(store, args.ecosystem, args.package, args.version)
        elif args.command in {"keygen", "sign-bundle"}:
            from .signatures import generate_keys, sign_bundle
            password = os.environ.get(args.password_env)
            if not password or len(password.encode()) < 16: raise ValueError("Encryption password environment variable is missing or shorter than 16 bytes")
            if args.command == "keygen": result = generate_keys(args.private_key, args.public_key, password.encode())
            else: result = sign_bundle(args.path, args.private_key, password.encode(), args.expires, args.output)
            store.event("signing-key-created" if args.command == "keygen" else "bundle-signed", result)
        elif args.command == "export":
            store.verify()
            report = store.get(args.id)
            if args.format == "sarif":
                from .exports import sarif
                result = sarif(report)
            else:
                from .dependencies import cyclone_dx
                if "dependencies" not in report: raise ValueError("This assessment predates dependency inventory; rescan before exporting an SBOM")
                result = cyclone_dx(report)
            if args.output:
                with args.output.open("x", encoding="utf-8") as stream: stream.write(json.dumps(result, indent=2, ensure_ascii=True) + "\n")
                result = {"path": str(args.output.resolve()), "format": args.format, "scan_id": args.id}
        elif args.command in {"approve", "approvals", "revoke-approval", "verify-load"}:
            from .trust import approve, approvals, revoke, verify_load
            if args.command == "approve": result = approve(store, args.id, args.expires, args.justification)
            elif args.command == "approvals": result = approvals(store)
            elif args.command == "revoke-approval": result = revoke(store, args.id, args.reason)
            else:
                result = verify_load(store, args.path, args.approval)
                print(json.dumps(result, indent=2, ensure_ascii=True))
                return 0 if result["verdict"] == "ALLOW" else 3
        elif args.command == "serve":
            from .webserver import serve
            serve(store, args.port, args.scan_root, args.model, args.rules_only)
            return 0
        else:
            if not args.rules_only: reviewer = GPUReviewer(args.model, timeout=args.timeout)
            targets = discover(args.path) if args.command == "corpus" else [args.path]
            reports = []
            for target in targets:
                report = scan(target, store, reviewer, args.policy, args.rules_only, args.profile, args.advisories, args.signature, args.public_key, args.key_pin,
                              require_local_artifacts=args.require_local_artifacts, require_npm_artifacts=args.require_npm_artifacts, require_go_artifacts=args.require_go_artifacts)
                reports.append(report)
                if args.command == "corpus":
                    print(json.dumps({"path": target, "id": report["id"], "verdict": report["verdict"], "findings": len(report["findings"])}), file=sys.stderr)
            if args.command == "corpus":
                verdicts = {verdict: 0 for verdict in RANK}
                for report in reports:
                    verdicts[report["verdict"]] += 1
                result = {"scans": len(reports), "run_verdicts": verdicts, "metrics": store.metrics()}
                if args.fail_on:
                    worst = max((report["verdict"] for report in reports), default=None, key=RANK.get)
                    result["threshold"] = args.fail_on
                    result["worst_verdict"] = worst
                    print(json.dumps(result, indent=2, ensure_ascii=True))
                    if worst is None:
                        return 3
                    if RANK[worst] >= RANK[args.fail_on]:
                        return 2 if worst == "QUARANTINE" else 3
                    return 0
            else:
                result = reports[0]
                if args.command == "upgrade-gate":
                    from .upgrades import upgrade_decision
                    decision = upgrade_decision(store, args.baseline, result["id"])
                    if decision["verdict"] != "ALLOW": decision["staging"] = stage(result, store, args.quarantine)
                    elif args.install_to: decision["staging"] = stage(result, store, args.install_to, install=True)
                    print(json.dumps(decision, indent=2, ensure_ascii=True))
                    return 0 if decision["verdict"] == "ALLOW" else 3
                if args.command == "gate":
                    if result["verdict"] != "ALLOW": result["staging"] = stage(result, store, args.quarantine)
                    elif args.install_to: result["staging"] = stage(result, store, args.install_to, install=True)
                print(json.dumps(result, indent=2, ensure_ascii=True))
                return {"ALLOW": 0, "QUARANTINE": 2, "BLOCK": 3}[result["verdict"]]
        print(json.dumps(result, indent=2, ensure_ascii=True))
        return 0
    except (OSError, ValueError, KeyError, RuntimeError, TypeError, zipfile.BadZipFile) as exc:
        from .analysis import redact
        print(json.dumps({"error": redact(str(exc)), "type": type(exc).__name__}), file=sys.stderr)
        return 4
    finally:
        if reviewer: reviewer.close()
