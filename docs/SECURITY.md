# Security Model
## Implemented controls
\- Local-first and offline-capable; no telemetry or source upload.
\- Analysis never executes project source.
\- Compiler invocation uses a fixed argument array with `shell=False` and a bounded timeout.
\- Source inventories skip symlinks, generated directories, caches, reports, and audit content.
\- File-size and project-file-count limits reduce accidental resource exhaustion.
\- UI binds to loopback and enforces an administrator-selected root directory.
\- Browser responses include a restrictive Content Security Policy, nosniff, no-referrer, and frame-ancestor protections.
\- CLI and UI actions produce hash-chained audit events; verification detects line modification, deletion within the chain, and reordering.
\- Evidence manifests are deterministic for unchanged included inputs and carry an overall manifest hash.
## Security boundaries
\- Audit records are tamper-evident, not cryptographically signed or remotely anchored.
\- GnuCOBOL compilation is a local process and is not sandboxed.
\- `--no-audit` is an explicit operator escape hatch and should be disabled by organizational wrappers in regulated environments.
\- The loopback UI has no user authentication and must not be exposed through port forwarding or a shared bind.
\- Text and data parsers require additional fuzzing before handling hostile inputs at scale.
## 1.7.0 enterprise evidence and signing controls

- Ed25519 signing is provided by the optional `cryptography` extra (`peacobol[signing]`), imported lazily; no hand-rolled cryptography. Private keys are read from `PEACOBOL_SIGNING_PRIVATE_KEY(_FILE)`, generated key files are created `0600` with exclusive-create and are never printed; envelopes pin the public key id (SHA-256 of SPKI DER) and verification fails closed on mismatch.
- Signed statements carry SLSA-style provenance (`buildDefinition` resolved dependencies + `runDetails` with deterministic invocation id) under the legacy predicate keys, so existing HMAC envelopes remain verifiable by algorithm dispatch in `verify_release`.
- `sbom-verify` validates CycloneDX shape and recomputes `bom_hash`; SBOM serials are content-sensitive.
- Submission plans carry `expires_at` (1–365 days) inside the hashed payload and may carry an HMAC approval signature with key-id pinning; `verify-plan` checks signature and plan hash. Approval keys are the existing environment-held attestation key — shared-secret provenance, not personal identity.
- The estate corpus (`examples/estate/`) is test data only; `docs/COMPATIBILITY.md` distinguishes validated surfaces from implemented-but-unvalidated ones (notably live GnuCOBOL compilation and z/OS).

## 1.6.0 assurance-depth controls

- Inter-procedural taint seeds callees only through resolved CALL targets with caller-side taint snapshots; unresolved/dynamic targets propagate nothing automatically (they remain PC401/PC503 signals in the caller).
- Findings baselines are plain fingerprint lists (rule + file + message hashes): they contain no source content, are written atomically, and `--baseline`/`--baseline-out` are mutually exclusive. Line numbers are deliberately excluded so unrelated edits do not churn the baseline; identical rule/file/message findings share a fingerprint.
- The scan cache (`.peacobol/scan-cache.json`) is keyed by content SHA-256 plus the rules-manifest hash, is written under the audit inter-process lock via atomic replace, and is ignored entirely when corrupt, symlinked, or schema-mismatched. It sits in the already-excluded `.peacobol` directory and never alters scan output.

## 1.5.0 parser-depth controls

- Free-format acceptance (`>>` directives, `*>` floating comments, free continuations) widens the accepted *grammar*, not the trust surface: the same file-size, file-count, symlink, and read bounds apply to every parsed line.
- Copybook directories from `peacobol.json` are sanitized before use: entries must resolve beneath the project root, must not be symlinks, and must be directories; malformed configs fall back to project-wide resolution.
- Level 66 RENAMES and level 88 condition names are modeled as data on the layout tree; neither executes anything nor extends record length beyond the renamed span.

## 1.4.0 compatibility and headless-core controls

- Every module parses under the Python 3.10 grammar (enforced by an automated test), so the declared `requires-python >= 3.10` floor is trustworthy on 3.10, 3.11, and 3.12+.
- `import peacobol`, the CLI, and the loopback server no longer import Tkinter eagerly; GUI modules load only when a GUI entry point is accessed. Headless/CI use does not pull desktop libraries into the trust surface.
- `peacobol/auth.py` is legacy and unused by the GUI; it no longer destroys the parent window, and the loopback server token bootstrap remains the only authentication mechanism.
- Audit head-hash lookup reads only the log tail under the existing inter-process lock; hash-chain semantics are unchanged.

## 1.3.0 release-evidence and validation controls

- Release-evidence surfaces are aligned across package metadata, runtime version, GUI title, loopback server header, launchers, automated tests, and signed-release identifiers.
- Rules integrity manifests are embedded in every scan and assurance report with reproducible rule-source hashes.
- Signed releases use an environment-held HMAC key (>= 32 bytes) and immutable content-addressed archives.
- Release verification checks the envelope signature and the archive bytes.

## Required before regulated production
Add sandboxed build workers, signed releases and rules, vault-managed credentials, RBAC, immutable audit storage, SAST/DAST, dependency and license scanning, threat modeling, fuzzing, independent validation, disaster recovery, retention controls, and sector-specific certification evidence.
## 0.3.0 build-control additions
\- Built-in profiles are immutable at runtime; project overrides are merged from local JSON and validated before use.
\- JCL program members and dataset names are allow-list validated before generation.
\- JCL generation is offline and has no submission, credential, network, or remote execution path.
\- Policy gates produce explicit failed-check identifiers and a non-zero CLI result for automation.
\- Build manifests avoid absolute project paths and hash source and available output artifacts.
\- Normalized diagnostics are bounded by the existing compiler output limit.
## 0.4.0 diagnostics controls
\- Spool files are limited to 10 MiB and checked before full reads.
\- Symlinked spool files are rejected.
\- Correlated source paths must resolve beneath the selected project root and must be regular non-symlinked files.
\- Source files larger than 5 MiB are not included in failure context.
\- Context excerpts are bounded to eight lines on either side of a source reference.
\- Site-specific catalog entries are local JSON, shape-validated, and never fetched remotely.
\- Failure bundles are deterministic and contain spool, source, and bundle integrity hashes.
\- Project profile compiler flags are allow-listed; execution and argument-forwarding options are rejected.
\- Audit logs reject symlink path components and use no-follow file opening where the platform supports it.
## 0.5.0 assurance controls
\- Assurance analysis reuses bounded, non-symlinked source discovery and excludes generated, audit, cache, and report directories.
\- Graph identifiers and SARIF locations come from discovered local source paths; no source content is uploaded.
\- Severity and change-impact gates are deterministic and produce a distinct non-zero exit status without executing source code.
\- Copybook impact files are parsed locally and their exact input hashes are recorded in the report.
\- Findings are review signals rather than claims of exploitability or runtime certainty.
\- Release, banking, and aerospace profile overrides cannot weaken inherited finding, warning, or evidence gates.
\- Build output directories and target components reject symlinks and remain contained beneath the project build root.
\- Audit append and verification operations share an inter-process lock over complete hash-chain transactions.
## 0.6.0 GUI and testing controls
\- The GUI binds only to `127.0.0.1`; no shared-bind option exists.
\- Every GUI path must be relative to the configured root and each component is rejected if it is a symlink.
\- The GUI serves server-rendered HTML without JavaScript and escapes all source-derived values.
\- Responses use restrictive CSP, frame denial, nosniff, no-referrer, and no-store headers.
\- Unknown routes return 404 and no static-file handler is exposed.
\- Coverage files are limited to 10 MiB and validated before normalization.
\- Test generation and golden comparison do not execute project code.
\- Every GUI request requires a cryptographically random per-launch token and an allowed loopback Host header, mitigating DNS rebinding.
\- Coverage gates require a valid evidence manifest and verified current source hashes; canonical paths prevent alias-weighted denominators.
\- Golden comparison binds checks, comparison, and hashes to bounded opened file descriptors.

## 0.7.0 enterprise controls

- No enterprise feature performs network I/O.
- Submission plans require explicit target enablement, HTTPS, an approved role, and a `vault://` reference; credential values are never accepted.
- JCL must be a regular file beneath the selected project root.
- Attestation HMAC keys must be at least 32 bytes and are read only from the process environment.
- Immutable evidence archives use exclusive creation, normalized archive metadata, duplicate-name rejection, and content hashes.
- Retention is dry-run-only and never removes data.
- Start scripts do not install software or connect to package repositories.

- The GUI launch token is single-use and is exchanged immediately for an HttpOnly SameSite session cookie; normal navigation is token-free.
- Enterprise target URLs reject embedded credentials, query strings, fragments, and non-HTTPS schemes.
- CycloneDX file entries use standard component and hash structures.
- Archive permissions, ownership, ordering, timestamps, and gzip timestamps are normalized for reproducibility.
