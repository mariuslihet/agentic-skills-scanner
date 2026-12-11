# Scanner capabilities added in v0.2

These additions operate in the scanner and CLI. The interface received only the requested removal of the logo/branding and monochrome styling.

## Recursive archive inspection

ZIP and TAR members are inspected recursively in memory. Source files inside nested bundles pass through the same AST, instruction, permission, dependency and reference analysis as top-level files. Evidence uses virtual paths such as `helpers.zip!/helper.py`; content and metadata are included in bundle digests. Nothing is extracted to disk or executed.

The scanner shares its file/member and uncompressed-byte budget across nested content. Nesting above three embedded archive levels, aggregate member limits, oversized members, encrypted ZIP entries, corrupted archives and duplicate virtual paths fail closed. Huge TAR members stop iteration so the scanner does not decompress their entire body merely to reach the next header. Unrecognized or binary formats still require review.

## Dependency inventory and lockfile audits

Scan reports now include a `dependencies` section generated from actual manifests and lockfiles. Supported inputs include requirements files, PEP 621 dependency declarations, npm package-lock v2/v3 and shrinkwrap, uv.lock and poetry.lock. Components distinguish declared constraints from versions resolved in a lockfile; neither is claimed to be proof of an installed package.

Checks identify missing or invalid artifact hash metadata, manifest/lock root drift, missing root package records, transitive npm install scripts, direct/local sources, unsupported lock formats, and incomplete parsing. No package is downloaded or installed and no vulnerability database is queried. Yarn and pnpm locks are recognized but produce explicit incomplete-coverage findings. uv/Poetry parsing is implemented; the executed regression cases use the actual npm lockfile and Python project manifests available in this workspace.

Export an assessed inventory as a CycloneDX 1.5 SBOM:

```powershell
.\run.ps1 scan D:\path\to\bundle --rules-only
.\run.ps1 export SCAN_UUID --format sbom --output D:\reports\bundle.cdx.json
```

Exports preserve the assessment UUID, timestamp, bundle SHA-256, real package names and versions, and declaration/resolution provenance. Existing output files are never overwritten. Historical assessments without a dependency inventory must be rescanned before SBOM export. Artifact hashes are inspected as lock metadata; downloaded package bytes are not independently validated. Registry vulnerabilities and arbitrary semantic-version constraint solving are outside these checks.

## Import and entrypoint graph

Reports now include `references.edges` and `references.entrypoints`. Python AST imports are resolved against local modules, including relative imports. JavaScript imports, exports and literal `require()`/`import()` calls use tree-sitter syntax trees. Missing local targets, path escapes, computed module targets and broken declared entrypoints become findings.

Manifest checks resolve npm `main`/`module`/`bin`, Python project scripts (`module:function`), and generic `entrypoint`/`entrypoints` fields. Missing modules and entrypoint symbols block under the coverage policy. External imports are recorded without pretending the dependency exists on disk. Bundler aliases, package export maps, arbitrary dynamic imports and reflective Python symbols may require manual review; a graph is not proof of complete runtime reachability.

## Explicit approvals and pre-load integrity gate

```powershell
.\run.ps1 approve SCAN_UUID --expires 2027-01-01T00:00:00+00:00 --justification "Reviewed this exact version for the intended local runtime"
.\run.ps1 approvals
.\run.ps1 verify-load D:\path\to\bundle --approval APPROVAL_UUID
.\run.ps1 revoke-approval APPROVAL_UUID --reason "This bundle is no longer authorized for the runtime"
```

Only a current, complete, audited ALLOW assessment can be approved. The source must still match its assessed digest. Approvals record expiry, justification, original review mode, required waiver IDs, and a fingerprint of scanner source files, Python runtime and parser package versions. Existing pre-v0.2 assessments require a fresh scan. A source change while the scanner process is running forces restart instead of attributing new source hashes to old loaded code.

`verify-load` returns exit `0` only when content, approval, expiry, waivers and implementation fingerprint still match. Unknown, changed, revoked, expired or stale approvals return BLOCK and exit `3`. Every check, approval and revocation is appended to the existing audited event chain. Staging also rejects reports that differ from their audited record.

Applications must invoke this gate before loading and honor its exit code. This is a content integrity decision, not an operating-system sandbox or automatic interception of all skill loads. Use immutable snapshots so a hostile writer cannot change files after a successful check. Local operator approvals are audited trust decisions, not publisher signatures. Rules-only approvals are explicitly labeled; no model is invoked or simulated during approval or a load check. Any requested model review continues to require the existing pinned CUDA backend.

## SARIF export

```powershell
.\run.ps1 export SCAN_UUID --format sarif --output D:\reports\bundle.sarif.json
```

SARIF 2.1.0 output contains actual rule IDs, severity levels, file/line locations, redacted source snippets, taint code flows and recorded waivers. Export reads the audited assessment and never generates new findings. Archive locations remain virtual paths and are labeled as such. Format references: [OASIS SARIF schema](https://github.com/oasis-tcs/sarif-spec/blob/main/sarif-2.1/schema/sarif-schema-2.1.0.json), [CycloneDX 1.5 schema](https://github.com/CycloneDX/specification/blob/master/schema/bom-1.5.schema.json).
