# PeaCOBOL Roadmap

## Delivered: 0.2.0 — Data Integrity and Audit Workbench
- Correct nested copybook offsets, `OCCURS`, and `REDEFINES`.
- COMP-3 and fixed-record decoding, EBCDIC support, JSONL/CSV conversion, and hex inspection.
- Hash-chained action auditing and reproducible evidence.

## Delivered: 0.3.0 — Build Profiles and IBM JCL
- Versioned development, release, banking, and aerospace profiles.
- IBM Enterprise COBOL compile/link/run JCL generation.
- Compiler diagnostic normalization and hashed build manifests.
- Profile-driven binary representation and encoding rules.
- Policy gates for warnings, findings, builds, and missing evidence.

## Delivered: 0.4.0 — Diagnostics Center
- ABEND and COBOL file-status knowledge bases.
- Spool return-code extraction and compiler/source correlation.
- Failure bundles with source context and integrity hashes.
- Deterministic investigation and remediation checklists.

## Delivered: 0.5.0 — Assurance and Change Impact
- Program call graph and copybook dependency graph.
- Copybook field-level change-impact analysis.
- Field read/write inventory and control-flow graph.
- Bounds, subscript, dangerous movement, and data-flow rules.
- SARIF export and configurable severity gates.

## Delivered: 0.6.0 — Test Workbench and GUI
- COBOL Check integration.
- Boundary and invalid-data generation from copybooks.
- Golden-master regression comparison.
- Coverage import and evidence linkage.
- Property-based and parser-fuzz test suites.

## Delivered: 0.7.0 — Enterprise Integration Foundations
- Db2 schema compatibility and bind-plan inventory.
- CICS and MQ resource inventories.
- Offline Zowe/zOSMF submission plans behind explicit allow-lists, TLS verification, RBAC roles, and vault-managed credential references (dry-run only).
- SBOM, signed attestations, immutable evidence export, and retention policies.

## Delivered: 0.8.0 — Desktop GUI and Enhanced Security
- Desktop GUI interface for project management and workbenches.
- Reusable widget library (ProgressBar, StatusLabel, ErrorDialog, ResultFrame).
- Authentication prompts with per-session tokens.
- Headless-safe automated GUI test suite.

## Delivered: 0.9.0 — Responsive Workbench Execution
- Background task runner keeps the Tk main loop free during scans.
- Indeterminate progress bar plus status-bar feedback for every workbench.
- Multilingual UI (English, Spanish, French, German, Chinese) via the i18n layer.
- Loopback server client (urllib-only, no new dependencies) for optional server mode.
- Workbench launchers accept required file picks before execution starts.
- Theme manager with light, dark, and high-contrast palettes and four font scales.
- One-click result export to `reports/gui/` with hash-chained audit events and a 10 MiB cap.

## Delivered: 1.0.0 — Release Hardening Foundations
- Rules integrity manifests: every scan and assurance report embeds a reproducible `rules_manifest_hash` of the rule-definition sources.
- `peacobol rules-manifest` / `rules-verify` CLI commands for CI tamper detection.
- Signed release workflow: `peacobol sign-release` produces an immutable archive plus HMAC-SHA256 envelope; `verify-release` checks signature and archive bytes.
- Release envelopes require `PEACOBOL_ATTESTATION_KEY` (>= 32 bytes) and reject whitespace-bearing release names.

## Delivered: 1.1.0 — Validation and Release Evidence
- Release evidence bundles assemble scan, SBOM, attestation, and export evidence into one hash-chained archive (`peacobol evidence`).
- Automated release validation gates: version consistency, launcher syntax, and packaging checks before tagging.

## Delivered: 1.1.1 — Release Evidence Patch
- Version alignment and regenerated release artifacts for the validated release-evidence foundation.

## Delivered: 1.2.0 — Release Evidence Automation
- Automated release evidence bundle generation integrated with signed release workflows.

## Delivered: 1.3.0 — Release Evidence Alignment
- Release-evidence surfaces aligned across package metadata, runtime version, GUI, server, launchers, tests, and signed-release identifiers; release artifacts regenerated.

## Delivered: 1.4.0 — Compatibility & Headless Core
- Full codebase audit (see `docs/AUDIT_REPORT.md`, 1.4.0 update). Python 3.10/3.11/3.12 support made real: the 3.12-only f-string in the loopback server is gone and the 3.10 grammar is test-enforced for every module.
- Lazy GUI loading: `import peacobol` and the CLI no longer require Tkinter; `python -m peacobol <command>` dispatches to the CLI.
- Single-source version (`peacobol/_version.py`, dynamic pyproject metadata), `peacobol version` command, audit tail reads, and the `auth.py` window-destruction fix.

## Delivered: 1.5.0 — Parser Depth
- Group-level `USAGE` inheritance and `SYNC`/`SYNCHRONIZED` slack-byte layout in copybooks.
- `OCCURS DEPENDING ON` dependent-object capture; level 66 `RENAMES` overlay spans; level 88 condition names with VALUE lists modeled instead of skipped.
- Free-format copybooks: `>>` compiler directives, `*>` floating comments, free continuation lines, declarations before column 8.
- Copybook resolution through project configuration (`peacobol.json` "copybooks" directories, sanitized beneath-root/non-symlink) for assurance layouts and graphs, with project-wide fallback.
- Still open from this theme: IBM Enterprise COBOL dialect golden fixtures and a parser fuzz corpus (carried into 1.6–1.8).

## Delivered: 1.6.0 — Assurance Depth
- Inter-procedural taint: external input propagates across resolved CALL edges (fixpoint, transitive) into callees via entry-taint seeding, with `tainted-call` flows and an `interprocedural` report summary.
- `PERFORM ... THRU/THROUGH` ranges with `perform-thru` control edges and per-paragraph ACCEPT taint summaries applied at PERFORM sites.
- `EVALUATE` tracked as conditional scope alongside nested `IF`, reducing taint-kill false negatives.
- Findings baseline/diff mode (`assure --baseline` / `--baseline-out`): fingerprint persistence, known/new annotation, severity gate on new findings only.
- SARIF fidelity: `partialFingerprints.peacobolFindingSha256` per result, stable across runs.
- Incremental scans: persistent content-hash cache (`.peacobol/scan-cache.json`) keyed by file SHA-256 and rules-manifest hash; corrupt/symlinked caches ignored, reports byte-identical.

## Delivered: 1.7.0 — Enterprise Evidence & Signing
- Public-key Ed25519 release signing via the optional `peacobol[signing]` extra (`sign-release --ed25519`, `keygen`, key-id-pinned envelopes); HMAC signing remains the stdlib default.
- SLSA-style provenance (`buildDefinition`/`runDetails` with resolved dependencies) in release and attestation statements.
- CycloneDX validation (`sbom-verify`) and content-sensitive SBOM serials.
- Estate validation corpus (`examples/estate/`) + documented compatibility matrix (`docs/COMPATIBILITY.md`) stating plainly what is validated vs. not (no live z/OS/GnuCOBOL compilation yet).
- `submission-plan` hardening: expiry timestamps and optional HMAC approval signatures (`verify-plan`).
- Fixed CLI `sign-release` overwriting its archive with the envelope JSON.

---

## Planned: 1.8.0 — CI & Quality Gates
- GitHub Actions matrix: Python 3.10–3.13 on Windows/Linux, test + build + `twine check` on every push.
- Lint and type gates (ruff, mypy) with a checked-in baseline; coverage reporting with a floor for core modules.
- Parser fuzzing job (the audit's noted gap) wired into scheduled CI.
- Release automation: build artifacts and checksums published with each GitHub release.

## Planned: 2.0.0 — Platform
- Sandboxed build worker for `peacobol build` (no longer an unsandboxed local process).
- Optional authenticated shared deployment (the loopback UI remains the default; anything beyond loopback requires real authentication, TLS, and RBAC).
- LSP server for COBOL copybooks/programs reusing the scan/assurance engines.
- Plugin API for custom rules and knowledge catalogs, with the rules-integrity manifest extended to cover plugin rules.
- Signed, remotely anchored audit log option for regulated environments.

## Standing gates before any regulated-production claim
Independent security review, threat modeling, performance baselines, recovery testing, and sector-specific certification evidence remain external prerequisites, unchanged since 1.0.0. PeaCOBOL's findings are deterministic review signals, not guarantees of correctness or exploitability.
