# Verified local execution

## Two additional capability batches: versions 0.3 and 0.4

Completed interprocedural Python summaries, mandatory operator profiles, upgrade regression gating, portable evidence verification, audited local OSV matching, and detached Ed25519 signatures. No dashboard features or appearance changes were added in these batches.

- Expanded full suite: **62 passed, 1 opt-in GPU test skipped**, 102.69 seconds.
- Separate real GPU execution: **1 passed, 62 deselected**, 50.35 seconds. Local Qwen2.5-7B generated a fresh review on the RTX 2070 with **29/29 layers offloaded to GPU**, measured inference **2205.42 ms**, and the actual timeout test passed.
- Final signing-boundary regression run: **14 passed, 50 deselected**, 8.91 seconds, including the added unsafe-inventory signing rejection. Across these runs, all **64 unique tests passed**.
- The cross-file test refactored an existing installed function into another module and verified propagation into its real subprocess sink. Tests did not execute scanned helpers.
- Profile checks exercised mandatory denials and a genuine GPU-required review. Upgrade CLI tests verified both installation of an allowed unchanged version and quarantine of a rejected candidate.
- Evidence tests verified actual ZIP output, independently pinned archive hashes, modified-member rejection and database-independent CLI verification.
- Cryptographic tests generated actual encrypted Ed25519 keys, signed and verified real bundles, and rejected changed content, wrong keys/passwords, tampered signatures, missing signatures, expired signatures and unsafe inventories. No cryptographic test doubles were used.
- Advisory tests used authentic, hash-pinned GitHub records and real package declarations, checked affected/fixed boundaries, detected database tampering and verified approval invalidation after importing another real advisory.

The two retained published advisory records were explicitly imported into the working application's local database. Original scan history remains **327 scans**; the audit now has **329 valid entries**, including the two real imports. Current head: `1a468d35c976d5795077152e0eb16e052f900b1bb6929804a0ad4725320df400`. These two validation records are not a comprehensive vulnerability feed. The app service was restarted to load the completed backend after checking for active scans.

Usage and boundaries: [v0.3 commands](capabilities-v0.3.md), [v0.4 advisory/signature commands](capabilities-v0.4.md).

## Version 0.2 capability expansion

The final expanded main suite passed **35 tests with 1 opt-in GPU test skipped** in 54.64 seconds. The separate real CUDA run passed that remaining test in 31.62 seconds: **36 unique tests passed overall**. Both commands used actual local files and the existing pinned local CUDA model. Test directories are `.test-runs/capabilities-final` and `.test-runs/capabilities-gpu`.

New exercised behavior: Python inspection inside a ZIP nested in TAR, nested archive traversal rejection, archive depth limits, corrupted archive failure, dependency inventory from the real `ROP2-wrapper-setup/analysis` npm manifest and lock, removal of an actual lock hash, lock/manifest drift, missing locked packages, declared Python dependency versions, local Python import resolution, entrypoint deletion, actual taint-to-SARIF export, safe export file creation, real-clock approval expiry, content-change rejection, revocation, and rejection of a modified assessment during staging.

The existing production history was preserved: all **327 audit entries** still verify with head `f04bcf70ec4d5b3f2c266caca624d6d87b9667ce89fe6d51c0b65c5bee60432c`. Older reports retain their original rules and results. New scans record rules `2026.12.11.2`, dependency inventories, reference graphs and implementation fingerprints; historical reports are not rewritten to imply they received new checks.

Browser DOM and computed-style checks confirmed title `Skill supply-chain scanner`, **zero logo/image/SVG/canvas elements**, plain navigation labels, black/white/grayscale foregrounds, backgrounds and borders, and the unchanged working inventory. The app process was restarted to load the expanded backend. Screenshot capture was unavailable; these UI checks used the actual rendered DOM and computed styles.

See [capabilities and CLI usage](capabilities-v0.2.md) for new commands, supported formats and scope boundaries.

## Original version 0.1 verification

Executed on 11 December 2026 on this workspace. The working project is `D:\PROIECTE\agentic-skills-scanner`. Changes are local and uncommitted; the enclosing repository's unrelated changes were preserved.

## Automated checks

- Main suite: **19 passed, 1 skipped**, 214.47 seconds. The skip was the opt-in GPU test.
- Separate GPU suite with `SKILL_SCANNER_GPU=1`: **1 passed, 19 deselected**, 97.77 seconds. This test performed fresh local inference and then killed the actual inference process with a 1 ms deadline; the install verdict held at QUARANTINE.
- Combined coverage: all **20 unique tests passed**. No mocked responses, replaced HTTP clients, simulated models, or generated scan-history fixtures.
- Actual archive attack: ZIP readability and manifest presence passed naive inspection; the traversal member was blocked, the archive was quarantined without extraction, and the two-event demonstration chain validated. See `data/archive-demo/result.json`.

The initial test runs exposed a temporary-directory ancestor permission issue in this restricted environment and a missing parent directory for pytest's explicit base directory. The test runner now creates its project-local test parent, and checks run within the writable project. Browser verification found an asynchronous row-loading filter race; list summaries now include bundle paths, eliminating unnecessary per-report fetching during filtering.

## Real corpus measurement

`scripts/measure_corpus.py` inspected **327 installed skill bundles, each once**, including fresh CUDA inference for `terminal-ops` and explicit rules-only scans for the others. The dashboard's records are those actual scans, not test results or imported example findings.

- ALLOW: 123
- QUARANTINE: 184
- BLOCK: 20
- Static scan median: 173.18 ms
- Static scan p95: 878.61 ms
- GPU inference: 2669.12 ms, 76 newly generated completion tokens
- GPU: NVIDIA GeForce RTX 2070; **29/29 layers offloaded to GPU**
- GPU assessment including weight/runtime hashing and startup: 77.11 seconds
- Audit: 327 entries; head `f04bcf70ec4d5b3f2c266caca624d6d87b9667ce89fe6d51c0b65c5bee60432c`

Full measured metadata, pinned weight hashes, run ID and token usage are in `measurements.json`. A previous startup attempt timed out during CUDA warmup and correctly quarantined its scan; the configured runtime uses a 4096-token context and disables the redundant startup warmup. Fresh inference itself remains required and GPU verified.

## Browser checks

Opened the actual local dashboard and verified the 327-entry audit indicator and distinct bundle count. Filtering for `council-multi-model` produced exactly its recorded assessment; opening it displayed exact JS call locations, taint evidence, and declared/observed permissions. Filtering for `terminal-ops` displayed the completed Qwen review, RTX 2070 identity, 29/29-layer evidence, and measured 2669.12 ms inference duration.

## Limits of this evidence

These are real measurements on installed community skills, not an independently labeled malicious/benign benchmark. Security documentation and legitimate privileged tooling can trigger findings. No malware prevalence, recall, or false-positive rate is claimed. The README documents bounded data-flow coverage, unsupported semantics, audit crash behavior, and filesystem race boundaries.

## 14 December 2026: offline scanner extensions

The implementation session added deterministic npm artifact binding, Pipenv/PEP 751/Yarn/Cargo inspections, local Actions reference graphs, Python GUI/plugin entrypoints and standard-library shadowing, Yarn configuration checks, credential redaction, destination policy, and Cargo-to-RustSec advisory matching. See [format coverage and limits](offline-scanner-extensions.md).

- Complete regression suite before the final review corrections: **287 passed, 1 skipped**, 1,344.62 seconds. The skip was the optional GPU test.
- Final feature suite, including the review corrections and additional regressions, in a separate local source copy: **94 passed**, 312.58 seconds.
- Existing affected-version, pinned-dependency, and empty-advisory-database checks against that final copy: **3 passed**, 2.26 seconds.
- After applying the verified corrections, all **40 scanner Python modules** in the project matched the tested copy byte-for-byte by SHA-256.

The final corrections preserve the root manifest during nested Yarn workspace checks, enforce workspace boundaries, reject unknown locked Pipenv indexes and unsupported source URLs, retain distinct npm integrity declarations, and connect Cargo identities to the `crates.io` advisory ecosystem. The full-suite count and the targeted counts overlap and should not be added as independent tests.

These runs used actual retained upstream inputs and explicitly labeled negative mutations. They did not request model inference or run package hooks, supplied action scripts, Rust builds, or containers. Fixture downloads were recorded separately with source URLs, digests, and license material. Changes remained local; no push was performed.

## 15 December 2026: further core capabilities

This session added deeper uv/Poetry lock graphs and artifact checks; Go module/workspace and h1 verification; Go OSV matching and strict artifact policies; agent lifecycle/Codex configuration inspection; pre-commit, Dev Container and uv installer checks; published Python/Rust source-package checks; Git LFS coverage blocks; and scoped CycloneDX dependency edges. See [the supported subsets and limits](offline-scanner-extensions-2.md).

Final complete regression suite: **404 passed, 1 skipped**, 216.12 seconds. The skip was the optional GPU test. The session added **109 regression cases** using retained real inputs and explicit mutations. This full run includes the final privacy, policy, source-package, LFS, graph-export, and compatibility changes.

Eight application-API scans used actual retained source archives, a real LFS pointer, developer configuration, an MCP Go project, official agent hooks, and Poetry metadata. Every report recorded model status `not_requested`. The isolated smoke-test store verified **nine audit events**: one actual local advisory import and eight scans. The imported Go record matched a declared dependency version; the Go build-list verification field remained false. No source package, installer, hook, container, or model payload was executed or hydrated.

These are partial upstream fixtures, not a labeled benign/malicious evaluation corpus. Their BLOCK/QUARANTINE outcomes are real static coverage and review results and do not establish that the upstream projects are malicious. Raw smoke-test results are retained in the development run directory rather than inserted into the application's normal history.

All **50 scanner modules** passed syntax parsing. The whitespace check passed, the README retains portable paths, and no UI/dashboard source was changed. A targeted privacy regression used a public artifact digest as inert header material; the final configuration exclusion and header redaction checks passed.
