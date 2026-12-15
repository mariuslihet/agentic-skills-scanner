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

### Integrity checks and CI

```shell
skill-scan --data ./data check-drift SCAN_UUID
skill-scan --data ./data check-drift SCAN_UUID --path OTHER_COPY
skill-scan --data ./data verify-snapshot STAGING_DIRECTORY
skill-scan --data ./data verify-audit --retained-head RETAINED_AUDIT_HEAD
skill-scan --data ./data corpus SKILL_PARENT_DIRECTORY --rules-only --fail-on QUARANTINE
```

`check-drift` compares current content to an audited scan and reports added, removed, and modified files without running a new scan. `verify-snapshot` checks the staging event, saved assessment, and payload against the audit database. Both return exit code `3` for content drift or gaps that leave bytes unverified. Missing or altered snapshot metadata is an integrity error, exit code `4`. Checks use the scanner's inventory format and do not grant permission to load the bundle.

Save a head from `verify-audit` outside the scanner's data directory. Later, `--retained-head` verifies that the chain still contains that checkpoint and reports how many entries follow it. This can detect a rollback to a valid older database and log.

`corpus --fail-on QUARANTINE` returns exit code `2` for quarantine and `3` for a block. Use `--fail-on BLOCK` to allow quarantine results in CI. With either threshold, an empty discovery exits `3`. The threshold applies to this run's verdicts, while the metrics field still includes recorded history.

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
- Python wheel integrity inspection: verify RECORD file hashes and sizes, missing or unlisted members, unsafe paths, and distribution metadata / filename / compatibility-tag consistency.
- Supplied-wheel artifact binding against requirements hash pins, with an optional mandatory local-wheel policy for scans, gates, corpus runs, and upgrade gates.
- Wheel dependency and interpreter metadata inventory, command-wrapper and plugin entry-point inspection, and package identity in SBOM/advisory pipelines.
- Dockerfile build-stage, image-pin, privilege, secret-mount, user, and POSIX command inspection; Compose host access, storage, lifecycle, build-reference, and execution inspection.
- PEP 723 inline Python script dependencies and interpreter constraints, plus Python GUI script AST/import/function-flow coverage.
- Archive path checks for case and Unicode normalization collisions, reserved Windows device names, and files that conflict with directory names.
- MCP JSON configuration inspection for local process launches, package runners, environment forwarding, and remote endpoints. Malformed declarations block the scan.
- npm configuration inspection for disabled TLS certificate verification, cleartext registries, literal authentication values, and custom package script shells.
- Node.js environment inspection for literal module-preload and debugger options, plus runtime TLS-verification bypass assignments.
- Additional npm lifecycle inspection for preparation, publishing, and packing hooks.
- Shell startup and direnv activation inspection, including Bash syntax-tree checks for recognized activation filenames.
- GitHub Actions workflow and composite-action inspection for mutable external references, unpinned container images, token write permissions, inherited secrets, direct script interpolation, privileged checkouts, self-hosted runners on untrusted events, and privileged containers.
- Python startup inspection for executable `.pth` lines and `sitecustomize.py` / `usercustomize.py` modules.
- Python build inspection for declared backend hooks, local backend search paths, and unpinned build requirements.
- pip configuration inspection for trusted-host overrides, extra or cleartext indexes, and explicitly disabled hash enforcement.
- Python AST inspection and bounded function-argument/return taint propagation across resolved local modules.
- JavaScript and Bash syntax-tree inspection, local import graphs, and declared entrypoint validation.
- Dangerous command, network access, credential-like literal, hidden Unicode/directive, and encoded-payload detection.
- Capability comparison, dependency pinning/lock audits, and optional offline advisory matching.
- Recursive pip requirements and constraint inspection with PEP 508 parsing, exact-version and marker handling, hash-mode validation, include boundaries, cycle detection, and source/TLS directive review.
- pnpm v9 dependency inventory for scoped packages, aliases, nested peer contexts, importer manifests, transitive snapshots, and separate boot dependencies; resolved versions flow into SBOM exports and local advisory checks.
- GPU semantic review with fresh generation, execution bounds, model provenance, and deterministic rule precedence.
- Audited approvals, pre-load integrity checks, upgrade gates, quarantine snapshots, signatures, and portable evidence exports.

Inventory limits are 4 MiB per file, 64 MiB total, 4,000 files/members, and three nested archive levels. Exceeded limits and unsupported inspection conditions produce explicit review/block decisions. Scanned contents are never executed or extracted to disk.

These configuration checks run automatically during `scan`, `gate`, and `corpus`. The MCP inspector recognizes `.mcp.json`, `mcp.json`, `mcp_config.json`, and `claude_desktop_config.json`. It reads `mcpServers` or `servers` declarations as static JSON. The scanner reports findings without copying raw MCP or `.npmrc` values into those findings or passing these files to the model. The checks do not resolve environment variables or contact configured servers.

Python installation checks also run automatically. Startup hooks are flagged because placement in a Python environment can activate them. The scanner inspects the supplied bundle without installing it. Build-backend paths that escape the project and malformed Python installer configurations produce non-waivable inspection blocks. pip configuration values are omitted from diagnostic snippets and model input. Extracted endpoint hostnames remain available to destination policies. Review flags for build hooks and search-path entries require operator assessment because legitimate packages can use these mechanisms.

Execution-surface checks inspect literal `NODE_OPTIONS` assignments in environment files and npm scripts. They flag preload options such as `--require` and `--import`, loader options, debugging options, and recognized runtime TLS bypass variables. Shell startup names and `.envrc` receive activation findings. Actual execution depends on the shell setup or direnv authorization. Environment files are omitted from raw model documents and source snippets. Extracted HTTP endpoint hostnames remain available for destination policies. Bash parsing is conservative for other shell dialects, and computed environment values are outside these literal-assignment checks.

Workflow checks run automatically for `.github/workflows/*.yml`, `.github/workflows/*.yaml`, `action.yml`, and `action.yaml`, including files inside inspected archives. The YAML parser preserves `on` as a string and records source lines. Duplicate keys, aliases, malformed supported structures, and the 64-level / 20,000-node parsing limits produce non-waivable inspection blocks. Remote action and reusable-workflow references require full 40-character commit SHAs; container references require SHA-256 digests. Local action references remain local and are not fetched. These checks are offline and execute no actions or scripts.

Script checks detect literal event and input context references substituted into `run` scripts, including dotted and quoted bracket notation. Passing values through environment variables avoids direct text substitution, but scripts still need safe quoting and handling. A privileged-checkout finding identifies an exposure that needs review; it does not prove that the checked-out code executes. Computed expressions, matrix-expanded runners, external workflows, repository event policies, and repository permission defaults cannot be fully resolved offline. See GitHub's [script injection guidance](https://docs.github.com/en/actions/concepts/security/script-injections) and [privileged pull-request workflow guidance](https://docs.github.com/en/actions/reference/security/securely-using-pull_request_target).

Wheel checks run automatically on standalone `.whl` archives and wheels bundled inside other archives or directories. A packed archive with a top-level `.dist-info/WHEEL` marker is also recognized when its extension has changed. Checks compare actual inventoried bytes with SHA-256, SHA-384, or SHA-512 RECORD digests. Weak, absent, or unsupported hashes, malformed records, duplicate rows, missing or unlisted files, and inconsistent metadata produce non-waivable inspection blocks. The required RECORD self-entry must have empty hash and size fields. Legacy `RECORD.jws` and `RECORD.p7s` members are excluded from RECORD coverage as specified by the wheel format; their signatures are not verified by this inspector.

Reports include `wheel_integrity` results with package identity, record status, and the number of files whose hashes and sizes matched. Valid wheel metadata supplies recognized package metadata for standalone wheel scans. A verified RECORD establishes internal consistency for inventoried members; overall scan coverage and policy decisions still apply, and it does not establish publisher identity or package safety. Retain a trusted external artifact digest or detached signature. Inventories now also retain per-file SHA-384 and SHA-512 digests, so earlier bundle digests and approvals need a fresh scan. No wheel is installed or executed. See the [wheel specification](https://packaging.python.org/en/latest/specifications/binary-distribution-format/).

pnpm checks run automatically for `pnpm-lock.yaml` in directories and inspected archives. The v9 reader inspects both documents when a separate boot document is present. It checks dependency references against snapshots and package entries, compares supplied importer manifests with recorded specifiers, validates SHA-256/384/512 SRI syntax and digest lengths, and flags declared build behavior or deprecations. Hash checks validate the recorded pins; package artifacts are not downloaded or compared with those hashes during lockfile inspection. Missing importer manifests receive a review finding.

Unsafe importer paths, malformed YAML, aliases, duplicate keys, missing graph entries, and unsupported schemas block inspection. Named-registry/runtime forms, local/direct sources, platform variants, patches, and resolution hooks remain outside complete registry coverage and produce explicit blocks. YAML parsing is limited to two documents, 64 levels, and 20,000 nodes across the file. The reader does not install dependencies, run pnpm, or execute hooks. See pnpm's [lockfile format](https://pnpm.io/lockfile-format) and [document layout](https://pnpm.io/lockfile).

Requirements inspection starts with files named `requirements*` or `constraints*` ending in `.txt` or `.in`, and follows local `-r` / `-c` includes using only supplied text. Each root is assessed separately. Include paths can traverse parent directories within the same bundle or archive, but cannot escape that boundary. Remote includes and environment substitutions are not resolved. Constraint declarations are recorded separately from installed components, and nested `-r` declarations switch back to requirement mode. Reports expose the inspected files, include edges, constraints, and hash-mode roots under `dependencies.requirements_graph`.

The parser handles continuations, comments, PEP 508 markers, and SHA-256/384/512 per-requirement hash pins. Any declared hash or `--require-hashes` activates hash checks across that root's reachable installation requirements. Missing hashes, unpinned versions in hash mode, malformed hashes, unconditional version/constraint conflicts, unsupported options, missing files, cycles, and boundary escapes produce non-waivable inspection blocks. Markers are retained without evaluating the operator environment. Constraints do not resolve version ranges into installed versions. Hash checks validate pin syntax and coverage; they do not fetch package artifacts or authenticate those pins.

Source overrides, cleartext indexes, trusted-host settings, and declared source builds produce review findings. Requirements and project dependencies now use `packaging.Requirement` rather than a name/version regular expression. Direct sources retain their type without copying raw URL credentials into dependency descriptions. Supported options are a conservative subset of pip's format. Inspection is bounded to 256 files, 32 include levels, 10,000 parsed statements and traversal steps, and 256 KiB per logical line. No pip commands, installations, environment expansion, or build hooks run. See pip's [requirements format](https://pip.pypa.io/en/stable/reference/requirements-file-format/).

`--require-local-artifacts` requires every installation requirement to declare an exact version and SHA-2 hashes and to have a supplied, internally verified wheel matching one of those hashes. The equivalent profile field is `require_local_artifacts: true`. Without this option, supplied wheels with matching package/version identities are still compared with available requirements pins, and a mismatch blocks. Comparisons stay within the same archive context; nested archives do not satisfy requirements outside their own context. Conditional requirements are checked conservatively without evaluating the operator environment. This checks supplied wheel candidates rather than simulating pip's index selection or resolving transitive dependencies.

```shell
skill-scan --data ./data scan BUNDLE_DIRECTORY --rules-only --require-local-artifacts
```

Reports include `artifact_verification` bindings and the top-level archive's actual compressed-byte hashes under `container`. Archive bytes are read once within the existing compressed-input bound and both hashed and inspected from that immutable snapshot. The canonical bundle digest still describes file content independently of ZIP compression or timestamps. RECORD consistency and artifact pin matching serve different purposes; use independently trusted pins. Neither step authenticates the publisher by itself. Artifact matching is limited to 10,000 comparisons.

Internally verified wheels contribute their own package identity and `Requires-Dist` declarations to dependency inventory. `origins` distinguish wheel metadata from declared wheel dependencies; optional markers remain visible, and these declarations do not establish which extras were installed. `Requires-Python` is validated but does not choose an interpreter. Command and plugin entry points are inspected without imports or invocation; malformed or duplicate declarations block. Entry-point and dependency metadata each have a 1,000-entry limit. Wheel identity and declarations flow into the existing CycloneDX and advisory operations.

Container inspection recognizes Dockerfile / Containerfile conventions and local Dockerfiles referenced by Compose. It tracks stage inheritance, digest pins, explicit container users, declared runtime commands, deferred ONBUILD instructions, build entitlements, SSH/secret mounts, and POSIX shell commands. Compose checks privileged execution, host namespaces and devices, capability additions, disabled isolation profiles, Docker sockets, sensitive bind mounts (including named-volume bind drivers), source pins, public port declarations, runtime overrides, environment inputs, build references, lifecycle commands, and health-check shells. Read-only Docker socket mounts remain privileged access. Declared commands are not executed, and ordinary command arguments are not assumed to be shell code.

These are supported-subset readers. Unknown Docker syntax, heredocs, non-POSIX shells, missing required local references, YAML aliases/duplicate keys, external Compose includes, and unsupported execution models produce explicit inspection blocks. Variable-dependent values receive review findings; no operator environment expansion or host mount access occurs. Raw Compose configuration is excluded from model documents and source snippets because it can contain credentials. Literal inline Dockerfiles retain exact source lines; quoted/folded inline strings point to the scalar declaration. Build inspection is bounded to 256 files, 2,000 instructions per file, 256 KiB logical instructions, and 20,000 command-tree nodes; Compose workload traversal is bounded to 1,000 workloads and eight lifecycle levels, with the shared YAML limits. See the [Dockerfile reference](https://docs.docker.com/reference/dockerfile/) and [Compose service reference](https://docs.docker.com/reference/compose-file/services/).

Python `.py` and `.pyw` files can supply standardized `# /// script` TOML metadata. Inline dependencies, markers, and Python constraints are inspected without running a launcher or resolving packages. Duplicate, nested, malformed, oversized, or conflicting declarations block; unknown metadata types are ignored, and unclosed blocks are ignored with an explicit finding. Custom tool source overrides remain unresolved and blocking. The scan is textual, as permitted by the [inline script metadata specification](https://packaging.python.org/en/latest/specifications/inline-script-metadata/). Metadata is bounded to 64 KiB, 1,000 dependency entries, and 256 script files. GUI scripts also receive Python syntax and function-flow analysis, with separate identities from adjacent `.py` modules.

Candidate wheels beneath identifiable sibling requirements directories are isolated to the roots that reference them. Shared wheel locations without a more specific requirements directory remain available within the same archive context. Requirements include provenance is retained in each installation declaration's `roots` field.

## Development and verification

Additional CPU-only capabilities inspect uv/Poetry dependency graphs and supplied artifacts, Go module/workspace checksums, agent lifecycle hooks and Codex MCP launches, pre-commit activation, Dev Container builds/features, and uv installer security settings. See [the additional offline capabilities and limits](docs/offline-scanner-extensions-2.md). Scans use real supplied files and do not install or execute their contents.

Published Python sdists and Rust crate archives receive source identity and hash-binding checks. Git LFS pointer-only content produces an explicit coverage block. New CycloneDX exports retain unambiguous supplied lockfile edges. The optional `--require-go-artifacts` flag enforces supplied Go ZIP/module-content verification without running Go or resolving a build.

```shell
skill-scan --data ./data scan BUNDLE_DIRECTORY --rules-only --require-go-artifacts
skill-scan --data ./data query-advisories --ecosystem go --package MODULE_PATH --version MODULE_VERSION
skill-scan --data ./data export SCAN_UUID --format sbom --output ./scan-sbom.json
```

The advisory query uses explicitly imported local records. The strict Go gate checks supplied artifacts for declared module requirements; the report continues to distinguish these declarations from an independently verified runtime build list.

New offline inspections cover packed npm artifact/SRI binding, Pipenv v6 manifest drift, PEP 751 local artifact hashes, modern Yarn dependency graphs and configuration, Cargo lock graphs and build scripts, local Actions execution references, Python GUI/plugin entrypoints, and standard-library shadowing. These features require no model or GPU. See [supported formats, policies, and limits](docs/offline-scanner-extensions.md).

Require supplied npm artifacts with:

```shell
skill-scan --data ./data scan BUNDLE_DIRECTORY --rules-only --require-npm-artifacts
```

Operator profiles can also set `require_npm_artifacts: true` and `deny_nonpublic_destinations: true`. The latter rejects literal private, loopback, link-local, and other nonpublic addresses and local destination names. It performs no DNS lookup and cannot establish where an ordinary hostname will resolve at runtime.

Install pytest in the active development environment, then run:

```shell
python -m pip install pytest
python test.py -q
```

The integration suite uses real skill corpora, source files, dependency manifests, and local model assets. Review prerequisites and fixture locations in [the tests](tests/) when setting up a new machine. Some fixtures currently refer to the original development environment and must be adapted; unavailable prerequisites can cause skips or failures. No test doubles or invented model output are supplied.

The workflow corpus retains an actual upstream `actions/checkout` workflow with its commit, SHA-256, and license in [tests/corpus/checkout](tests/corpus/checkout/). Security regression cases explicitly mutate that source to test failures and are not presented as upstream behavior. Tests do not contact GitHub.

The [wheel corpus](tests/corpus/packaging/) retains the published `packaging` 25.0 wheel, including its licenses. Its recorded provenance contains the PyPI release URL, artifact URL, and published SHA-256, which was checked when downloading. Tests verify those exact bytes locally and explicitly mutate copies for integrity regressions. Tests do not contact PyPI.

The [pnpm corpus](tests/corpus/pnpm/) retains an upstream `structured-clone-es` lockfile and package manifest with its license, commit, and per-file SHA-256 digests. The real lockfile contains 560 pinned packages. Regression tests mutate copies to check graph failures, manifest drift, hashes, workspace paths, aliases, boot-document handling, and unsupported inputs. Tests run offline.

The [requirements corpus](tests/corpus/requirements/) retains Python's upstream release-tools requirements file and license, pinned to a commit with per-file SHA-256 digests. It contains 43 hash-pinned packages. Regression tests mutate copies to exercise includes, constraints, markers, hash failures, source directives, and work limits. Tests run offline.

Additional pinned corpora retain the published [wheel command package](tests/corpus/wheel-cli/), upstream [Python-image and Immich container definitions](tests/corpus/containers/), and actual [uv maintenance scripts](tests/corpus/inline-script/). Each includes source provenance, hashes, and licenses. Tests deliberately mutate copies for failure cases and never install packages, build images, start containers, or run the supplied scripts.

Further offline corpora retain an actual [npm tarball](tests/corpus/npm-tarball/), [Pipenv manifest and runtime locks](tests/corpus/pipenv/), [Yarn dependency graph and configuration](tests/corpus/yarn/), [uv composite action](tests/corpus/local-action/), and [746-package Cargo lockfile](tests/corpus/cargo/), with source digests and licenses. Unavailable Yarn patch content remains explicitly unresolved in the retained upstream input.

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
