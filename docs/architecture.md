# Architecture and threat model

```mermaid
flowchart LR
  F[Local skill directory or archive] --> I[Bounded inventory and digests]
  I --> P[Manifest and permission parser]
  I --> A[Python AST / JavaScript and Bash trees]
  I --> T[Instruction / secret / encoding inspection]
  P --> D[Capability difference]
  A --> D
  T --> R[Deterministic policy]
  D --> R
  I --> G[Digest-pinned local CUDA reviewer]
  G --> V[Most restrictive verdict]
  R --> V
  V --> DB[(SQLite + report hashes)]
  DB --> L[Hash-chained JSONL]
  DB --> UI[Loopback dashboard]
  V --> Q[Verified quarantine or install snapshot]
```

## Assets and adversaries

Assets: agent instruction hierarchy, local credentials, runtime configuration, active skills, installed tool permissions, and assessment history. An attacker controls a third-party skill's files, markdown, manifests, scripts, encoded payloads, archive metadata, and symlinks. The attacker may try to execute code during inspection, hide instructions, omit requested scopes, leak credentials through reports/model input, or replace bytes between assessment and installation.

Trusted: scanner installation, selected local model/runtime pins, OS filesystem permissions, configured policy and waiver operator. The model is advisory and untrusted for authorization. Scanner input is data, never imported as a module or executed. Local administrators and compromised scanner binaries exceed this boundary.

## Controls and outcomes

| Threat | Control | Evidence |
|---|---|---|
| Archive traversal, duplicate members, symlink escape | Reject members before reads; no extraction; reparse rejection | Per-member finding; actual archive attack test |
| Commands and exfiltration | Python AST, JS/Bash syntax trees, bounded taint, capability diff | Source location and trace |
| Prompt hierarchy takeover | Text rules, hidden-character/comment inspection, isolated AI prompt | Instruction evidence plus independent static decision |
| Credential leakage in output | Redaction before snippets, persistence and semantic input | Real installed security-guide examples in tests |
| Unknown/uninspectable contents | Explicit coverage findings; deterministic block/review | Inventory issues and coverage field |
| AI failure, prompt injection, timeout | Most restrictive verdict, authenticated private subprocess, hard deadline | GPU logs, provenance, usage and failure status |
| Replacement after scan | Content-bound report and rehash of staged snapshot | Mutation regression test |
| Audit manipulation | Chained JSONL mirrored in SQLite; audited report/waiver hashes | Tamper and missing-record tests |
| Cross-site scan requests / DNS rebinding | Exact loopback Host, same-origin token, configured roots, CSP | Actual HTTP regression tests |

## Data lifecycle

Every scan has a new UUID and a stable content-based assessment ID. Rules and findings are deterministic; timestamps, IDs, model text and measured latencies are naturally run-specific. SQLite stores complete redacted reports; JSONL stores report hashes and decision metadata. Original skill files are never altered by scanning. Gate snapshots preserve evidence and require explicit ALLOW for installation. Waivers retain findings and only suppress eligible policy effects for one digest until expiry.

## Deliberate exclusions

No automatic external vulnerability-feed fetch, package registry lookup, automatic model download, runtime execution of scanned scripts, or independent ground-truth labeling. Dependency auditing checks manifests/locks; optional known-vulnerability matching uses only explicitly imported local OSV records and records dataset scope. It does not identify every vulnerability or typosquat. A missing secret finding does not prove a bundle contains no secret. A hash pin proves byte identity. Optional Ed25519 verification adds authenticity relative to an independently trusted public-key pin; signature validity does not establish safety.
