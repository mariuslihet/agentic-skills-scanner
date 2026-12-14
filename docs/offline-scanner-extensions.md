# Offline scanner extensions

These inspections use supplied files and deterministic parsing. They do not load a model, install dependencies, execute package hooks, build containers, or contact registries.

## npm artifacts

Packed npm tarballs are inspected for package identity, lifecycle hooks, implicit native builds, and declared executable targets. Their actual compressed bytes can be bound to SHA-2 SRI pins from supported npm lock inputs. Repacking identical source changes the artifact and invalidates the pin. Archive boundaries isolate candidates. Use `--require-npm-artifacts` or the `require_npm_artifacts` profile setting to require local artifacts and usable pins; missing or mismatched content blocks approval.

Modern Yarn cache checksums identify cache archives. They are retained separately and are never treated as registry tarball SRI pins.

## Python lock inputs

Pipenv v6 locks are checked against the canonical Pipfile hash, including custom dependency categories. Locked versions, hashes, indexes, TLS settings, markers, and runtime-lock selection are inspected. A Pipfile selecting `use_pylock` requires its actual adjacent runtime lock; scanning a different lock cannot establish runtime coverage.

PEP 751 lock-version 1.0 files expose locked identities, environment declarations, package references, and artifact declarations. Local artifacts are checked against their declared SHA-2 hashes and optional size using inventoried bytes. Unsafe paths, unavailable local artifacts, malformed sources, and unresolved package references block completeness. VCS and source-tree installations remain explicit unresolved inputs.

## Yarn

Modern Yarn schema 8 supports npm identities, dependency descriptors, aliases, optional edges, overrides, and supplied workspaces. Workspace identity comes from actual package metadata. Patch sources require additional review and remain unresolved; the scanner does not manufacture replacement versions or claim to apply patches. Yarn Classic grammar and other schema versions remain explicitly unsupported.

Yarn configuration inspection checks nested registry/TLS settings, inline authentication, cleartext allowances, weakened checksum behavior, installation protections, and project-supplied Yarn executables/plugins. Referenced executable files must be present and inspectable within the supplied project. Literal credentials stay out of diagnostics and model inputs. Setting semantics follow [Yarn's configuration reference](https://yarnpkg.com/configuration/yarnrc).

## Rust

Cargo lock versions 3 and 4 provide package identities, registry SHA-256 checksums, pinned Git source declarations, and uniquely resolved dependency links. Unsupported source forms, malformed checksums, duplicate identities, missing/ambiguous targets, and parser budgets block completeness. Source-less entries are retained as workspace identities; the scanner does not claim their source was retrieved. Cargo manifest inspection identifies explicit and default build scripts and procedural-macro libraries. Missing or escaping build-script references block approval. No Cargo commands or Rust compilation run.

Cargo identities can also be matched against explicitly imported local OSV records for the `crates.io` ecosystem. Query with `--ecosystem cargo`. The retained [RustSec advisory](../tests/corpus/rustsec/) records its source, digest, and license. Advisory matching compares supplied versions; it does not establish platform or vulnerable-function reachability, and absence of an imported match does not establish safety.

## Python execution declarations

PEP 621 console scripts, GUI scripts, and plugin entrypoint groups are resolved against supplied modules, including `src/` layouts. Reserved plugin groups, malformed declarations, absent modules, and missing symbols are reported. Symbol status distinguishes locally defined exports from module-only and unresolved bindings; imported or dynamic attributes are not claimed as verified callables. Absolute imports that resolve to supplied files sharing a standard-library name receive a shadowing finding. Built-in modules are excluded from local resolution. The standard-library name set follows the interpreter running the scanner.

## Destinations and credential disclosure

URL user information is redacted centrally, including structured findings and traces. Inline URL authentication is reported without copying its value. The optional `deny_nonpublic_destinations` profile setting rejects nonpublic literal addresses and local hostnames, including abbreviated/octal/hexadecimal IPv4 spellings and IPv4-mapped IPv6. Address classification performs no DNS lookup. An ordinary hostname remains unresolved for this check; a runtime network boundary is needed to prevent DNS rebinding or runtime address changes.

## Local Actions references

The scanner follows local reusable workflows and composite actions, checks `workflow_call` declarations, detects cycles, and validates Node action main/pre/post files. Referenced custom Docker action build files enter the existing Dockerfile inspector. Local action steps resolve from the checkout workspace; Node and Docker entry files resolve from the action directory. References cannot escape their workspace or archive context. Ambiguous action metadata, missing inspectable files, malformed metadata, and inspection-budget exhaustion block completeness.

The graph budget is 256 metadata files, 2,048 local edges, and ten nested execution levels. This is a conservative static inspection budget. It does not retrieve remote action source or prove shell-script file references complete. Direct untrusted expression insertion into `actions/github-script` JavaScript is checked alongside shell `run` scripts.

## Retained real inputs

The test corpus contains published `@ampproject/remapping` tarball bytes, upstream Pipenv inputs, an upstream Yup Yarn dependency graph and configuration, an upstream uv composite action and Cargo inputs, and a published RustSec OSV record. Each includes recorded source provenance, cryptographic digests, and license material. Regression cases explicitly mutate copies to exercise failure handling; they are not represented as upstream behavior.
