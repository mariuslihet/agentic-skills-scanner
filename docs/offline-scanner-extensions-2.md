# Additional offline scanner capabilities

These inspections run during ordinary rules-only scans. They use supplied bytes, parse declarations, and produce evidence without model inference, package installation, hook execution, container provisioning, or remote source retrieval.

## Python lock graphs and artifact declarations

`uv.lock` schema 1 through revision 5, adjacent script locks ending in `.py.lock` / `.pyw.lock`, and Poetry lock formats 2.0 / 2.1 receive structured inspection under `dependencies.python_locks`. Package identity, source type, markers, constraints, dependency edges, and strong artifact hashes are validated. Declared wheel/sdist filenames must agree with package identity. Supplied adjacent artifacts are checked against the declared hash and optional size.

Poetry freshness uses its canonical dependency-content hash, including PEP 621 and dependency-group inputs. The uv check compares retained local-project metadata with declared dependency membership, version constraints, extras, and constraint/build-hash declarations. It expands dependency-group includes and rejects cycles. It is not a complete reimplementation of uv's resolver or freshness algorithm: marker environments and every tool option are not semantically resolved. VCS/archive/directory sources outside the inspected subset remain explicit coverage gaps.

The inspection budget is 5,000 packages, 10,000 artifact declarations, and 100,000 reference comparisons per lock. Source artifacts remain source-build inputs; verifying their declared bytes does not execute or approve a build. Existing strict wheel policies retain their wheel-only meaning.

## Go modules, workspaces, and actual content hashes

`go.mod`, adjacent `go.sum`, and `go.work` are inspected under `dependencies.go_modules` and `dependencies.go_workspaces`. The scanner validates canonical module/version declarations, checksum syntax, replacement identities and paths, exclusions, workspace members, duplicate modules, and unsupported directives. It reports toolchain, tool, runtime-debug, and replacement declarations that need contextual review.

Go requirements are minimum version declarations. The scanner does not run Go's minimal-version-selection algorithm or retrieve transitive module manifests. `build_list_verified` remains false, and inventory components are not marked as resolved build selections. Workspace replacements are explicitly unresolved rather than silently applied.

Supplied module ZIPs are compared with `go.sum` using the Go `h1` content-tree algorithm: sorted entry names and file-content digests determine the checksum. Compression and ZIP timestamps do not. Standard proxy-cache paths ending in `MODULE/@v/VERSION.mod` also receive the separate `go.mod` content checksum check. References remain within their archive context. Bounded artifact rereads verify enclosing and member SHA-256 snapshots before interpreting bytes; no archive is extracted.

Locally imported OSV records with ecosystem `Go` can match these declared versions, accepting either `--ecosystem go` or `--ecosystem golang`. A version-range match does not establish the final selected build version, target platform, or vulnerable-function reachability. No record is fetched during a scan. The retained Go advisory is an actual response concerning a dependency declared by the retained MCP server project.

The module parser caps statements/checksum entries at 10,000 and module archive comparisons at 128 per module. The shared archive/file size, depth, and member limits also apply.

`--require-go-artifacts` or the profile setting `require_go_artifacts: true` requires actual ZIP and proxy `go.mod` content matching the h1 declarations for every inspected required module. Missing artifacts, empty module inventories, and local replacements that cannot be bound to these remote pins block approval. Sibling project artifacts do not satisfy each other's declarations. This policy still does not establish a transitive MVS build list.

## Agent hook and Codex launch configuration

Claude settings, plugin hook files, hook declarations in parsed manifests, and Codex TOML configurations are inspected under `agent_configurations`. The inspector identifies lifecycle command execution, background hooks, model/agent hooks, HTTP event delivery, broad permissions, isolation/approval bypass declarations, notification commands, MCP process/package-runner launches, and remote authentication configuration.

Plugin hook configuration references are followed with cycle and file-budget checks. Literal `$CLAUDE_PLUGIN_ROOT` references resolve inside the supplied plugin. An unestablished runtime project root, missing/non-text script, unsafe path, malformed configuration, or unsupported hook execution type blocks completeness. Arbitrary shell expansion and every command argument are not resolved. A prompt or agent hook is inspected as data; the scanner does not invoke its model.

Raw agent configuration is excluded from evidence snippets and model documents. Summaries contain execution types and local references rather than command text, HTTP headers, or environment values. This protects reported data without certifying that credentials are absent from the source bundle. Declared disabled hooks remain visible as declarations; activation depends on the consuming runtime.

Budgets are 256 configuration files, 128 profiles per configuration, and 1,024 hook handlers per file.

## Developer Git hooks

Pre-commit configuration inspection reports remote revisions that lack full commit pins, executable activation, entry overrides, additional installer dependencies, and local script targets. Local paths cannot leave their supplied project; missing script content and uninspected installer-language inputs block completeness. Remote hook implementations are not downloaded, and `remote_sources_inspected` remains false. An immutable revision alone is not a source-code safety claim.

Pre-commit configuration is treated as sensitive: raw command values are excluded from generic snippets and model documents. Generic security-pattern findings retain their rule and source location while omitting matched configuration values. Central redaction also masks Basic/Bearer authorization material.

## Dev Containers and feature installers

Dev Container JSONC supports comments and trailing commas while preserving strings and rejecting duplicate keys or malformed data. Reports identify host/container lifecycle commands, mutable image/feature references, privilege/isolation changes, engine sockets, credential/root mounts, runtime TLS bypasses, module preloads, and editor extension provisioning.

Local Dockerfile and Compose references enter the existing container inspectors, including custom filenames. Local feature manifests require inspectable `install.sh` content. Unsupported or escaping references and missing build/feature content block completeness. No Docker commands, image pulls, feature installers, or lifecycle commands run. Remote images/features remain declarations whose source content was not retrieved.

## uv installer configuration

`uv.toml` and `[tool.uv]` settings expose build/isolation permissions, disabled hash requirements, TLS exceptions, cross-index selection, source/resolution overrides, and subprocess credential providers. Dynamic/local source URLs outside the supported subset remain explicit gaps. Environment substitution and credential-provider execution are not performed.

## Published source packages and Git LFS coverage

Python source archives receive PKG-INFO identity/header checks, static project-identity comparisons, modern build-metadata checks, dynamic-field handling, and declared license-file presence checks. Rust `.crate` archives receive filename/root/manifest identity checks and validation of declared VCS provenance. Supported Python core metadata versions are 2.2 through 2.6. Source archives remain build inputs; no build is executed or certified.

Actual compressed source bytes can be bound to supplied requirements hashes or registry Cargo.lock checksums. These comparisons retain archive and project isolation. `source_artifact_verification.bindings` records actual matches/mismatches; `all_source_artifacts_bound` distinguishes supplied but unbound artifacts from verified bindings. A true `complete` comparison status by itself does not mean every artifact has a trusted pin. VCS declarations and matching hashes do not authenticate a publisher independently.

Git LFS pointer inspection reports the actual declared OID and size and sets `payload_inspected: false`. A pointer-only file, malformed pointer, or unsupported transfer configuration blocks completeness; the scanner does not hydrate objects or fetch a model payload. A retained real pointer references a 440,473,133-byte payload, but only its small pointer and upstream license are retained. `.lfsconfig` endpoint overrides are reviewed without following them.

## Dependency-graph exports

New assessments opt into version 1 graph export. CycloneDX output includes unambiguous Cargo/uv/Poetry lock edges whose endpoints identify existing scoped components. Ambiguous or unavailable endpoints are omitted and counted, rather than fabricated. Exported metadata states this limited scope; Go MVS/build edges are not invented. Historical assessments without the graph-export version retain their earlier export structure, including for evidence verification.

## Retained inputs

Fixtures retain pinned upstream uv/Poetry projects, an MCP Go server, published Go proxy artifacts, an OpenSLO workspace, official Claude/Codex configuration, Poetry's pre-commit settings, Microsoft's Python Dev Container, an official container feature, published Python/Rust source archives, and a real Git LFS pointer. Each retained input includes provenance and hashes, with license material retained beside it or inside published artifacts. Negative regression cases explicitly mutate copies; no invented scan history or model responses are used.

Relevant upstream references: [uv locking](https://docs.astral.sh/uv/concepts/resolution/), [Go modules](https://go.dev/ref/mod), [Go directory hashes](https://pkg.go.dev/golang.org/x/mod/sumdb/dirhash), [Claude hooks](https://code.claude.com/docs/en/hooks), and [Codex configuration](https://developers.openai.com/codex/config-reference/).
