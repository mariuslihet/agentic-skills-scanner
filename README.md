# Agentic Skills Supply-Chain Scanner

An offline security scanner and pre-install policy gate for agent skills, plugins, scripts, and ZIP/TAR bundles. It inspects code and instructions without executing them, records evidence in SQLite, and returns **ALLOW**, **QUARANTINE**, or **BLOCK**.

Results come from actual files and scan runs. Model review uses local weights with verified CUDA execution; there is no remote model service or CPU inference fallback.

## Requirements

- Python 3.11 or newer.
- Local skill directories or archives to inspect.
- For model review: a compatible NVIDIA GPU, CUDA-enabled llama.cpp runtime, local GGUF weights, and a digest-pinned model manifest.

Static inspection is available with `--rules-only` and does not load a model. Installation may require package downloads; scanning, advisory matching, signing, and model inference operate locally.

## Installation

Open a terminal in your checkout of this repository and create a virtual environment:

```shell
python -m venv .venv
```

Activate it on Windows PowerShell:

```powershell
.venv\Scripts\Activate.ps1
```

Or on macOS/Linux:

```sh
source .venv/bin/activate
```

Install the application and inspect the available commands:

```shell
python -m pip install .
skill-scan --help
```

Use the Python executable name appropriate to your system if it differs from `python`. Run the following examples from the checkout with the virtual environment active.

## Quick start

Uppercase arguments such as `SKILL_DIRECTORY`, `MODEL_MANIFEST`, and `SCAN_UUID` represent your own inputs or IDs returned by the scanner. No example skill data is generated or installed automatically.

```shell
skill-scan --data ./data scan SKILL_DIRECTORY --rules-only
skill-scan --data ./data scan SKILL_DIRECTORY --model MODEL_MANIFEST
skill-scan --data ./data serve --scan-root SKILL_PARENT_DIRECTORY --model MODEL_MANIFEST
```

For a dashboard using static inspection only:

```shell
skill-scan --data ./data serve --scan-root SKILL_PARENT_DIRECTORY --rules-only
```

Open [the local application](http://127.0.0.1:8777). The dashboard scans only directories explicitly permitted by `--scan-root`. It uses local assets and displays records from the selected database; a new database starts empty.

`--data ./data` keeps history and audit state relative to your current working directory. Choose a writable location under your control. This global option precedes the command.

## Configure GPU review

Supply a manifest with `--model MODEL_MANIFEST`. Configure it for your installation rather than reusing another machine's file locations or hashes.

The manifest requires:

- `backend`: `llama-cuda`.
- `model_id`: an identifier for the actual local model.
- `model`: the fully resolved local GGUF location, using the first shard for a split model.
- `runtime`: the fully resolved local CUDA-enabled llama.cpp server executable location.
- `files`: every GGUF shard's fully resolved location mapped to its actual SHA-256 digest.
- `runtime_files`: the runtime executable and its DLL files mapped to their actual SHA-256 digests.

See [manifest verification](skill_scanner/gpu.py) for the enforced format. Runtime packaging and library layout must match that verifier; do not assume every operating-system/runtime combination is supported. Static inspection does not require GPU assets.

Every pinned file is verified before loading, and full GPU layer offload must be confirmed before inference. Missing GPU support, invalid pins, inference errors, or timeouts hold the verdict at least at QUARANTINE. A profile requiring GPU review blocks when that requirement is unmet. Pins establish integrity relative to local trust, not publisher identity.

## CLI workflows

```shell
skill-scan --data ./data discover SKILL_PARENT_DIRECTORY
skill-scan --data ./data corpus SKILL_PARENT_DIRECTORY --rules-only
skill-scan --data ./data gate SKILL_DIRECTORY --rules-only --quarantine ./quarantine
skill-scan --data ./data gate SKILL_DIRECTORY --model MODEL_MANIFEST --install-to ./reviewed-skills
skill-scan --data ./data history
skill-scan --data ./data show SCAN_UUID
skill-scan --data ./data diff BEFORE_UUID AFTER_UUID
skill-scan --data ./data metrics
skill-scan --data ./data verify-audit
```

Quarantine and installation destinations must be separate from the source bundle. The gate creates a unique, digest-verified snapshot and preserves the original. It never overwrites an existing installation. Quarantining a copy does not disable a previously installed source; agent runtimes must call the gate before loading and honor its verdict.

| Exit code | Meaning |
|---|---|
| `0` | ALLOW or successful operation |
| `2` | QUARANTINE |
| `3` | BLOCK |
| `4` | Execution, configuration, or integrity error |

### Policies and upgrades

```shell
skill-scan --data ./data scan SKILL_DIRECTORY --rules-only --policy policy.example.yaml
skill-scan --data ./data scan SKILL_DIRECTORY --rules-only --profile profiles/offline.yaml
skill-scan --data ./data gate SKILL_DIRECTORY --model MODEL_MANIFEST --profile profiles/gpu-review.yaml
skill-scan --data ./data upgrade-gate UPDATED_SKILL_DIRECTORY --baseline BASELINE_SCAN_UUID --rules-only --quarantine ./quarantine
```

Severity policies configure ordinary finding decisions. Operator profiles enforce mandatory restrictions on capabilities, destinations, paths, dependencies, and review requirements. Waivers cannot override mandatory profile decisions, critical findings, or non-waivable inspection failures. AI can only maintain or increase the deterministic decision.

`waive` records an exact bundle digest, observed rule ID, future timezone-aware expiry, and justification. `approve`, `verify-load`, and `revoke-approval` manage expiring runtime authorization. Use each command's `--help` for its required arguments.

### Evidence and advisories

```shell
skill-scan --data ./data export SCAN_UUID --format sarif --output ./findings.sarif.json
skill-scan --data ./data export SCAN_UUID --format sbom --output ./dependencies.cdx.json
skill-scan --data ./data pack-evidence SCAN_UUID --output ./evidence.zip
skill-scan verify-evidence ./evidence.zip --sha256 RETAINED_ARCHIVE_SHA256
skill-scan --data ./data import-advisory LOCAL_OSV_JSON
skill-scan --data ./data scan SKILL_DIRECTORY --rules-only --advisories
```

Evidence verification needs no scanner database or model. Retain the expected digest independently of the untrusted package. Existing export files are not overwritten.

Advisory matching uses only explicitly imported local OSV records. Two authentic records are included for reproducible validation, with [source provenance and digests](resources/advisories/provenance.json). They are not a comprehensive vulnerability feed and are not automatically imported into every new database. The application does not fetch advisory updates during scanning. An absent advisory match does not establish safety.

### Signatures

The `keygen`, `sign-bundle`, and `verify-signature` commands support detached Ed25519 attestations. Private keys are password-encrypted; the CLI reads the password from a named environment variable rather than a password argument. Verification requires an independently trusted public-key fingerprint.

Signatures bind inspected content and an expiry interval. A valid signature never overrides a scanner block. Keep private keys and detached signature outputs outside the signed bundle. See the [signing guide](docs/capabilities-v0.4.md) and command help for the full workflow.

## Inspection capabilities

- SHA-256 and BLAKE3 inventories, manifest parsing, archive magic inspection, and symlink/reparse-point guards.
- Recursive ZIP/TAR inspection in memory with shared size, member-count, and nesting limits.
- Python AST inspection and bounded function-argument/return taint propagation across resolved local modules.
- JavaScript and Bash syntax-tree inspection, local import graphs, and declared entrypoint validation.
- Dangerous command, network access, credential-like literal, hidden Unicode/directive, and encoded-payload detection.
- Capability comparison, dependency pinning/lock audits, and optional offline advisory matching.
- GPU semantic review with fresh generation, execution bounds, model provenance, and deterministic rule precedence.
- Audited approvals, pre-load integrity checks, upgrade gates, quarantine snapshots, signatures, and portable evidence exports.

Inventory limits are 4 MiB per file, 64 MiB total, 4,000 files/members, and three nested archive levels. Exceeded limits and unsupported inspection conditions produce explicit review/block decisions. Scanned contents are never executed or extracted to disk.

## Development and verification

Install pytest in the active development environment, then run:

```shell
python -m pip install pytest
python test.py -q
```

The integration suite uses real skill corpora, source files, dependency manifests, and local model assets. Review prerequisites and fixture locations in [the tests](tests/) when setting up a new machine. Some fixtures currently refer to the original development environment and must be adapted; unavailable prerequisites can cause skips or failures. No test doubles or invented model output are supplied.

To opt into genuine GPU tests, set `SKILL_SCANNER_GPU=1` in your shell and run:

```shell
python test.py -q -m gpu
```

Provide a valid local model manifest before those tests. See [verification evidence](docs/verification.md) for historical results and their measurement scope; results are not automatically applicable to a different machine or dataset.

The archive demonstration accepts an existing skill document and a new output directory:

```shell
python scripts/demo.py SKILL_DOCUMENT ./demo-output
```

It packages real input bytes with deliberately adversarial traversal metadata, demonstrates the scanner gate, and quarantines the archive without extraction or execution.

## Scope and limitations

This is a conservative static scanner, not proof of safety or an antivirus verdict. Educational dangerous examples, URL documentation, and credential examples may trigger review. No detection-rate or false-positive-rate claim is made without independently labeled evaluation data.

Data-flow analysis is bounded. Dynamic dispatch, reflective imports, complex object fields, nested closures, TypeScript, PowerShell semantics, and arbitrary encodings need deeper review. The local model reviews instructions and static evidence, rejects oversized context instead of silently truncating it, and cannot authorize a deterministic block.

Runtime scanning makes no external network requests. Loopback HTTP connects the browser and the private authenticated CUDA subprocess. A firewall or OS isolation is still needed for a machine-wide network guarantee. Static analysis, hashing, version matching, cryptography, and tokenization use host computation; neural layers require verified GPU execution.

Audit checks detect inconsistent records, edits, and missing entries. A crash between SQLite commit and JSONL append fails closed and needs operator recovery. An administrator able to rewrite both stores can rebuild the chain; retain its head separately for stronger rollback evidence. Concurrent mutation remains a filesystem race boundary: use read-only or immutable snapshots when untrusted writers may change content after a successful check.

## Further documentation

- [Architecture and threat model](docs/architecture.md)
- [Archive, dependency, approval, and export capabilities](docs/capabilities-v0.2.md)
- [Cross-file analysis, profiles, upgrades, and evidence packages](docs/capabilities-v0.3.md)
- [Offline advisories and signed bundles](docs/capabilities-v0.4.md)
