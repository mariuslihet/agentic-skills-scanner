# Second capability batch: offline advisories and signed bundles

This batch follows the cross-file analysis, operator profiles, upgrade gate and evidence-package work in v0.3. It adds two more scanner capabilities. No dashboard features or appearance changes were made.

## Audited offline advisory matching

```powershell
.\run.ps1 import-advisory resources\advisories\GHSA-8q59-q68h-6hv4.json --source-url https://github.com/advisories/GHSA-8q59-q68h-6hv4
.\run.ps1 query-advisories --ecosystem pypi --package PyYAML --version 5.4
.\run.ps1 scan D:\incoming\skill --rules-only --advisories
```

`import-advisory` reads a bounded local OSV JSON record. Its canonical digest, import time, source provenance and unmodified structured content are stored in SQLite and bound into the audit chain. Identical records are deduplicated. A conflicting or older revision of the same ID cannot replace the latest modified timestamp. Database edits and unaudited imports fail integrity verification.

`query-advisories` checks only locally imported records. PyPI versions use PEP 440 ordering; npm versions use SemVer ordering. Matching covers explicit affected versions and introduced/fixed/last-affected/limit intervals. Unsupported ranges, unresolved dependency versions or incompatible version strings remain unknown and require review. Withdrawn records are retained but are not treated as active vulnerability matches.

`scan --advisories` compares real dependency inventory records with that local database and records the database snapshot digest. Positive affected-version matches become findings with the actual advisory ID and supplied severity. An empty requested database or an unresolved applicable version cannot silently pass. No installed-package or exploitability claim is inferred from a declared version. Packages without a local record are explicitly outside this dataset's coverage; absence of a match does not establish safety.

The operator profile field `require_advisory_check: true` makes this check mandatory. Approvals that depend on an advisory snapshot are held for rescan when new local records change that snapshot. Upgrade comparisons also detect snapshot changes.

### Authentic validation records

The project retains two published GitHub Advisory Database JSON records for reproducible offline testing, not as a comprehensive vulnerability feed:

| Record | Published source | Raw-file SHA-256 |
|---|---|---|
| GHSA-8q59-q68h-6hv4 | [GitHub advisory](https://github.com/advisories/GHSA-8q59-q68h-6hv4) | `b94edfff8b34d862582c3954f48698d0da9b209f168bab953a12c9ca3f69b20a` |
| GHSA-6757-jp84-gxfx | [GitHub advisory](https://github.com/advisories/GHSA-6757-jp84-gxfx) | `1fa638188415d1e4877db5f6b26b42b71dc4be7fcc51bb87afa8e9f88aca6f76` |

Records were downloaded during development from the repository paths listed in `resources/advisories/provenance.json`. The scanner does not download records or use an advisory API during operation. Import updates are explicit operator actions using locally available files. The regression cases check real historical affected/fixed boundaries and the project's real PyYAML 6.0.4 declaration, without creating invented CVEs or vulnerability labels.

## Detached Ed25519 content signatures

Prepare an encryption password of at least 16 bytes in an environment variable through your trusted secret manager; the CLI accepts the variable name, never a password argument.

```powershell
.\run.ps1 keygen --private-key D:\keys\skill-private.pem --public-key D:\keys\skill-public.pem --password-env SCANNER_SIGNING_PASSWORD
.\run.ps1 sign-bundle D:\reviewed\skill --private-key D:\keys\skill-private.pem --password-env SCANNER_SIGNING_PASSWORD --expires 2027-01-01T00:00:00+00:00 --output D:\attestations\skill.sig.json
.\run.ps1 verify-signature D:\reviewed\skill --signature D:\attestations\skill.sig.json --public-key D:\keys\skill-public.pem --key-pin TRUSTED_PUBLIC_KEY_SHA256
.\run.ps1 gate D:\incoming\skill --signature D:\attestations\skill.sig.json --public-key D:\keys\skill-public.pem --key-pin TRUSTED_PUBLIC_KEY_SHA256
```

Key generation uses real Ed25519 cryptography and stores the private key as password-encrypted PKCS8 PEM. Passwords and private key material are never included in command results or audit events. Key outputs and signature outputs must be new files. On systems supporting POSIX file modes, the private key is created with mode 0600; Windows access remains governed by the containing directory's ACLs. Use an appropriately protected key directory.

A signature binds the canonical bundle's SHA-256 and BLAKE3 digests, validity interval, format/domain, algorithm and signer identity. Signing and standalone verification reject incomplete inventories, unsafe archive members, uninspectable archive contents and special files whose contents were not fully bound into the inventory. The key pin is SHA-256 over the raw 32-byte public key, and is returned by `keygen`. Obtain/retain that fingerprint independently of the untrusted bundle. Signature outputs and private keys cannot be placed inside the signed directory, preventing self-referential content or accidental inclusion of the private key.

Verification authenticates the exact inspected bundle identity, checks the pinned public key, and rejects altered signatures, altered content and expired/future-dated attestations. A mandatory signature profile uses `require_signature: true` and may constrain `trusted_signers` to explicit key pins. Missing/invalid/untrusted signatures block regardless of model output or waivers. A valid signature **never** overrides risky code, instruction, policy or advisory findings.

Approvals retain the signature's expiry, and pre-load verification rejects them after it expires. Upgrade comparisons detect signer changes or removal of signature assurance. Signing asserts content provenance relative to the independently trusted key; it does not prove a bundle is safe, identify a publisher without a separate trust relationship, or automatically revoke previously approved versions. Use the existing approval-revocation command to revoke runtime authorization.

All signing and verification operate locally. Cryptographic operations, version parsing and static scanning use ordinary host computation; requested neural model inference still uses the pinned CUDA backend exclusively. Implementation uses [cryptography's Ed25519 API](https://cryptography.io/en/latest/hazmat/primitives/asymmetric/ed25519/) and pinned local library versions.
