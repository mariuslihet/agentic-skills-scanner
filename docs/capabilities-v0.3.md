# Scanner capabilities added in v0.3

This release adds analysis, policy enforcement, upgrade control and portable evidence. No dashboard features or appearance changes are included. The black-and-white interface and absence of logos are preserved.

## Interprocedural Python taint analysis

The scanner now constructs symbolic summaries for local Python functions and resolves imported function calls. Summaries record parameter dependencies, returned values and command/network sinks. At call sites, argument taints replace the callee's parameter labels. Repeated analysis propagates these dependencies across local modules until summaries stabilize.

Reports include `flow_analysis.functions`, `flow_analysis.flows`, concrete source locations and local-call propagation evidence. A concrete file/environment/input source reaching a command or network sink through another file produces `cross-file-tainted-sink`, a CRITICAL finding. Bare function parameters alone are not presented as verified untrusted input. Nothing from the scanned skill is imported or executed.

Bounds are 120,000 aggregate AST nodes, 400 functions/methods, 16 summary rounds and 24,000 summary dependency entries. Exceeding a budget produces a non-waivable coverage block. Branches, containers and unknown transformations are handled conservatively. Dynamic dispatch, arbitrary instance types, nested closures, mutations of object fields, generators and environment-dependent import paths are not fully modeled. This is a bounded analyzer, not a proof of runtime safety. Trace steps are source/call evidence, not an observed execution trace.

The cross-file regression test refactors the actual installed `instinct-cli.py` `_main_worktree_root` function into a helper module, retaining the existing function body and imports. It verifies source propagation from the caller to the actual subprocess sink in that helper. This is a real-code refactoring test, not a claim that the original skill is malicious.

## Enforceable operator profiles

```powershell
.\run.ps1 scan C:\Users\drago\.codex\skills\terminal-ops --rules-only --profile profiles\offline.yaml
.\run.ps1 gate D:\incoming\skill --profile profiles\gpu-review.yaml
```

Profiles are strict YAML or JSON objects with `version: 1` and a non-empty `name`. Supported fields:

| Field | Effect |
|---|---|
| `deny_capabilities` | Block observed capabilities matching a glob, such as `network` or `filesystem.*`. |
| `allow_domains` | Require detected HTTP(S) literal hosts to match the supplied host list. An explicit empty list denies all detected hosts. |
| `deny_domains` | Deny exact hosts or `*.subdomain` patterns. Suffix matching respects hostname boundaries. |
| `deny_paths` | Block quoted path literals matching case-insensitive normalized path patterns. |
| `deny_rules` | Make matching finding rule IDs mandatory blocks. |
| `deny_dependencies` | Block observed dependency identities matching `ecosystem:name@version` patterns. Unresolved declarations use `unresolved` as the version label. |
| `deny_dynamic_egress` | Block recognized Python HTTP calls whose destination cannot be resolved to a literal or module-level constant. |
| `require_gpu_review` | Require a completed local CUDA review; rules-only mode cannot satisfy it. |

Profile decisions are mandatory and cannot be waived or weakened by the severity policy. A digest of the parsed operator profile is stored with the assessment. Domain checks include documentation URL literals, so a profile can require review of documentation endpoints too. Path checks inspect literals, not every computed filesystem access. The egress checker recognizes a bounded set of Python HTTP clients; it is static policy enforcement, not a network firewall. Operator dependency denials are explicit local policy, not invented vulnerability advisories.

The shipped `offline.yaml` profile denies network, privilege elevation, credential reads, global configuration writes and deletion. `gpu-review.yaml` requires genuine local model review through the existing CUDA backend. Neither profile downloads data or calls an external service.

## Upgrade regression gate

```powershell
.\run.ps1 scan D:\reviewed\skill --rules-only
.\run.ps1 upgrade-gate D:\incoming\skill --baseline BASELINE_SCAN_UUID --rules-only --quarantine D:\held-upgrades
```

The upgrade command scans the candidate freshly and compares audited versions. It blocks new observed/declared capabilities, new endpoint hosts, added/updated dependency identities, changed entrypoints, new unwaived HIGH/CRITICAL evidence and policy changes. Both baseline and candidate must be ALLOW assessments with the required comparison coverage and the same current implementation fingerprint. Historical or stale reports require a rescan; unsupported coverage is never treated as an empty result.

Every decision records an `upgrade-check` event with concrete differences. Rejected candidates are staged in quarantine. `--install-to` stages an installation only after the upgrade gate permits it. The original source is preserved, and all staging uses the existing digest verification and exact audited report checks. This gate intentionally treats dependency version changes as requiring review rather than assuming every upgrade is safe.

## Portable evidence packages

```powershell
.\run.ps1 pack-evidence SCAN_UUID --output D:\reports\skill-evidence.zip
.\run.ps1 verify-evidence D:\reports\skill-evidence.zip --sha256 RETAINED_ARCHIVE_SHA256 --audit-head RETAINED_AUDIT_HEAD
```

An evidence ZIP includes the redacted assessed report, SARIF findings, CycloneDX SBOM, audit checkpoint and a member manifest with SHA-256 digests and byte lengths. The archive's SHA-256 is returned and recorded as an `evidence-export` audit event. Existing evidence files are not overwritten. Original skill source, secrets, model weights and executable helpers are not packaged.

Verification needs neither the scanner's SQLite database nor a model. It checks the independently supplied archive digest, expected member set, size bounds, duplicate/symlink/encryption guards, member digests, report identity, and agreement between included exports and the report. An optional retained audit head binds the checkpoint value. The checkpoint is a retained head, not a complete audit-membership proof. A checksum supplied from an untrusted source establishes no publisher identity; retain it separately through a trusted channel.
