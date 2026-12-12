# Changelog

## 1.7.0 — Enterprise Evidence & Signing

### Added

- Public-key release signing: `peacobol sign-release --ed25519` signs with Ed25519 (optional `peacobol[signing]` extra, `cryptography`); envelopes carry a `key_id` pinned to the public key and `verify-release` dispatches by `signature_algorithm`. `peacobol keygen` generates PKCS8/SPKI PEM keypairs (0600, exclusive-create, refuses overwrite, never prints key material). Keys come from `PEACOBOL_SIGNING_PRIVATE_KEY(_FILE)` / `PEACOBOL_SIGNING_PUBLIC_KEY(_FILE)`.
- SLSA-style provenance: release and attestation statements now carry `buildDefinition` (with resolved evidence dependencies) and `runDetails` (builder + deterministic invocation id), alongside the legacy predicate keys.
- `peacobol sbom-verify <file>` validates CycloneDX 1.4–1.6 documents (shape, hash formats, `bom_hash` recomputation); invalid documents exit 3.
- Submission-plan hardening: plans expire (`--expires-days`, default 7, bounds 1–365, `expires_at` in the hashed payload) and can carry an HMAC approval signature (`--sign`, key-id pinned); `peacobol verify-plan <file>` verifies approval + plan hash (exit 3 on failure).
- Estate validation corpus (`examples/estate/`) exercised end-to-end by the test suite, and `docs/COMPATIBILITY.md` documenting validated vs. unvalidated platforms/compilers.

### Fixed

- CLI `sign-release` no longer overwrites the freshly created archive with the envelope JSON (`emit` now prints the envelope to stdout, like `immutable-export`).

### Changed

- SBOM serial numbers are content-sensitive (derived from project name + file hashes) instead of name-only.
- Version advanced from 1.6.0 to 1.7.0.

## 1.6.0 — Assurance Depth

### Added

- Inter-procedural taint: external input accepted in a caller is propagated along resolved CALL edges (fixpoint over callsites, including transitive chains) and seeded into callees, so sensitive use in a subprogram is flagged (PC503) with `tainted-call` data flows and an `interprocedural.entry_taint` summary in the report.
- `PERFORM ... THRU/THROUGH` ranges: control-flow gains `perform-thru` edges, and ACCEPT taint summaries of performed paragraphs (ranges included) are applied at the PERFORM site.
- `EVALUATE` blocks count as conditional scope, so conditional overwrites inside `WHEN` arms no longer kill taint.
- Findings baseline/diff: `peacobol assure --baseline-out <file>` persists finding fingerprints (rule + file + message); `--baseline <file>` annotates findings `known`/`new`, and the severity gate evaluates new findings only. `finding_fingerprint()` / `apply_baseline()` are public assurance APIs.
- SARIF results carry `partialFingerprints.peacobolFindingSha256` matching the baseline fingerprint.
- Incremental scans: `scan_project()` memoizes per-file analysis in a content-hash cache (`.peacobol/scan-cache.json`, keyed by SHA-256 and the rules manifest hash); corrupt or symlinked caches are ignored and cache failures never fail a scan. Report output is unchanged. `use_cache=False` bypasses it.

### Changed

- Version advanced from 1.5.0 to 1.6.0.

## 1.5.0 — Parser Depth

### Added

- Group-level USAGE inheritance: elementary items without their own USAGE clause take the nearest ancestor's usage, so storage layout matches COBOL semantics for packed/binary groups.
- `SYNC` / `SYNCHRONIZED` (LEFT/RIGHT) slack-byte alignment in copybook layout, based on each item's natural alignment.
- `OCCURS ... DEPENDING ON` capture (`occurs_depending_on`), with layouts still using the maximum occurs bound.
- Level 88 condition names modeled on their item (`condition_names` with parsed VALUE lists) instead of being silently skipped.
- Level 66 RENAMES modeled as an overlay span over the renamed items (`renames_thru`), excluded from record-length growth.
- Free-format copybook support: `>>` compiler directives, `*>` floating comments, free continuation lines, and declarations starting before column 8.
- Config-driven copybook resolution: `peacobol.json` "copybooks" directories are honored (sanitized to beneath-root, non-symlink paths) by `resolve_copybook()` and by assurance field layouts/graphs, with project-wide matching as fallback.

### Changed

- Version advanced from 1.4.0 to 1.5.0.

## 1.4.0 — Compatibility & Headless Core

### Added

- `peacobol version` command printing the package version and Python version as JSON.
- `python -m peacobol <command>` now dispatches to the CLI (no arguments still launches the GUI).
- `peacobol/_version.py` as the single source of truth for the package version; `pyproject.toml` reads it dynamically.
- Audit-regression test suite (`tests/test_release_140.py`): Python 3.10 grammar for every module, Tkinter-free imports, module dispatch, single-source version, audit tail reads.

### Changed

- GUI exports (`PeaCOBOLGUI`, `start_gui`, `WORKBENCH_KEYS`) load lazily, so `import peacobol` and the CLI work on headless systems without Tkinter.
- Removed the unused Tkinter-pulling `start_gui` import from the CLI and the unused `authenticate`/`NetworkClient` imports from the GUI.
- Audit `_last_hash` reads only the tail of the log instead of scanning the entire file on every append (append cost no longer grows linearly with log size).
- `license` metadata uses the SPDX string form; package keywords/classifiers and pytest configuration added.

### Fixed

- **Python 3.10/3.11 compatibility:** the loopback server used a Python 3.12-only f-string (nested double quotes), so it failed to import despite `requires-python = ">=3.10"`. The checklist rendering now precomputes its HTML, and the full test suite passes on 3.10, 3.11, and 3.12.
- `auth.authenticate()` destroyed the parent GUI root in its `finally` block; it now restores the window and rejects empty credentials. The function is legacy/unused — real authentication is the server token bootstrap.
- SBOM version detection no longer breaks on dynamic-version pyprojects; it reports the target project's version and falls back to the package version only for PeaCOBOL itself.

### Changed

- Version advanced from 1.3.0 to 1.4.0.

## 1.3.0 — Release Evidence Alignment

### Changed

- Version advanced from 1.2.0 to 1.3.0.
- Release evidence surfaces aligned across package metadata, runtime version, GUI title, loopback server header, launchers, automated tests, and signed-release identifiers.
- Release artifacts regenerated for the validated release-evidence foundation.

## 1.2.0 — Release Evidence Automation

### Added

- Automated release evidence bundle generation integrated with signed release workflows.

### Changed

- Version advanced from 1.1.1 to 1.2.0.

## 1.1.1 — Release Evidence Patch

### Changed

- Version advanced from 1.1.0 to 1.1.1.

## 1.1.0 — Validation and Release Evidence

### Added

- Release evidence bundles: `peacobol evidence` assembles scan reports, SBOM, attestations, and immutable exports into one hash-chained archive.

### Changed

- Version advanced from 1.0.0 to 1.1.0.

## 1.0.0 — Release Hardening Foundations

### Added

- Rules integrity manifests: every scan and assurance report embeds `rules_manifest_hash`, a reproducible hash of the rule-definition sources.
- `peacobol rules-manifest` / `rules-verify` CLI commands for CI tamper detection.
- Signed release workflow: `peacobol sign-release` produces an immutable archive plus HMAC-SHA256 envelope; `verify-release` checks signature *and* archive bytes.
- Release envelopes require `PEACOBOL_ATTESTATION_KEY` (>= 32 bytes) and reject whitespace-bearing release names.

### Changed

- Version advanced from 0.9.0 to 1.0.0.

## 0.9.0 — Responsive Workbench Execution

### Added

- Background `TaskRunner` executes workbenches on worker threads; callbacks marshal back onto the Tk main thread.
- Indeterminate progress bar while a workbench runs, plus success/error status-bar states.
- Bilingual UI strings (English, Spanish, French, German, Chinese) through the `I18N` layer.
- Loopback-only `NetworkClient` (stdlib `urllib`, no new dependencies) for optional server-mode execution.
- Reusable widget library: `ProgressBar`, `StatusLabel`, `ErrorDialog` with actionable tips, `ResultFrame` JSON pane.
- Headless-safe GUI test suite (12 tests) covering imports, i18n, task dispatch, and busy-state locking.

### Changed

- Workbench buttons launch selected analyses against the opened project directory.
- Diagnostics, impact, test, golden, coverage, and DB2 workbenches prompt for required input files before dispatch.
- Version advanced from 0.8.0 to 0.9.0.

## 0.7.0 — Enterprise Integration Foundations

### Added

- Db2 copybook compatibility and incompatibility gates.
- Db2, CICS, and MQ resource inventories.
- Guarded offline Zowe/zOSMF submission plans.
- CycloneDX-style SBOM generation.
- Local keyed attestations and verification.
- Reproducible immutable evidence archives and dry-run retention plans.
- Enterprise resources, DB2 compatibility, and SBOM GUI views.
- Windows, native Linux, and WSL launchers.
- One-time GUI bootstrap exchange into an HttpOnly SameSite session cookie.

### Security

- Submission planning requires an enabled HTTPS allow-list target, an approved role, and a `vault://` credential reference.
- Submission planning is dry-run-only and contains no network client.
- Attestation keys require at least 32 bytes and are never persisted.
- Evidence archives reject duplicate filenames and existing outputs.
- Retention planning never deletes files.

### Changed

- Version advanced from 0.6.0 to 0.7.0.

## 0.6.0 — Test Workbench and GUI

- Copybook test generation, golden comparison, verified coverage, parser robustness, and token-protected multi-workbench GUI.

## 0.5.0 — Assurance and Change Impact

- Dependency graphs, field/flow inventories, structural impact, SARIF, gates, and integrity hardening.

## 0.4.0 — Diagnostics Center

- Spool analysis, local catalogs, source correlation, checklists, and failure bundles.

## 0.3.0 — Build Profiles and IBM JCL

- Versioned profiles, JCL generation, diagnostics, manifests, and policy gates.

## 0.2.0 — Data Integrity and Audit Workbench

- Hierarchical copybooks, records, evidence, auditing, and safer local operation.

## 0.1.0

- Initial project manager, analyzer, copybook inspector, local UI, GnuCOBOL adapter, evidence generator, sample, and tests.
