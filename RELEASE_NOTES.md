# PeaCOBOL 1.7.0 Release Notes

## Release theme

**Enterprise Evidence & Signing**

This release adds public-key Ed25519 release signing as an optional-extra alternative to shared-secret HMAC, SLSA-style provenance in release/attestation statements, CycloneDX SBOM validation, expiring and approval-signed submission plans, and a validated estate corpus with a documented compatibility matrix.

## Delivered

- Ed25519 signing (`sign-release --ed25519`, `keygen`, key-id-pinned envelopes) via the optional `peacobol[signing]` extra; HMAC signing unchanged.
- SLSA-style `buildDefinition`/`runDetails` provenance with resolved dependencies in signed statements.
- `sbom-verify` CycloneDX validation command; content-sensitive SBOM serials.
- Submission plans with `expires_at` and optional HMAC approval signatures; `verify-plan` command.
- `examples/estate/` validation corpus and `docs/COMPATIBILITY.md`.
- Fixed CLI `sign-release` archive overwrite bug.

## Validation summary

- The full automated test suite passes on Python 3.10, 3.11, and 3.12, including the new 1.7.0 evidence/signing tests and the estate-corpus pipeline test.

## Boundary

No network connection and no job submission is performed. Ed25519 signing is local (env/file-held keys); HMAC remains shared-secret integrity unless the signing extra is installed. z/OS, Db2, CICS, and MQ remain static-analysis only — see `docs/COMPATIBILITY.md` for what is and is not validated.

# PeaCOBOL 1.6.0 Release Notes

## Release theme

**Assurance Depth**

This release deepens assurance analysis: taint now flows across PERFORM THRU ranges and resolved CALL boundaries into callees, EVALUATE blocks are tracked as conditional scope, findings baselines let gates fail only on new issues, SARIF results are fingerprint-stable, and scans are incremental via a content-hash cache.

## Delivered

- Inter-procedural taint propagation over the program call graph with callee seeding and `tainted-call` flows.
- PERFORM THRU control edges and per-paragraph ACCEPT taint summaries applied at PERFORM sites.
- EVALUATE-aware conditional-scope tracking.
- `assure --baseline` / `--baseline-out` findings baseline-diff mode with fingerprint annotations.
- SARIF `partialFingerprints` (peacobolFindingSha256).
- Persistent content-hash scan cache (`.peacobol/scan-cache.json`); identical scan reports with or without cache hits.

## Validation summary

- The full automated test suite passes on Python 3.10, 3.11, and 3.12, including the new 1.6.0 assurance-depth tests.

## Boundary

No network connection, no job submission, and no public-key release signing is performed. Signing uses a local environment-held HMAC key.

# PeaCOBOL 1.5.0 Release Notes

## Release theme

**Parser Depth**

This release deepens the COBOL copybook parser — the accuracy ceiling identified by the 1.4.0 audit — with group USAGE inheritance, SYNC alignment, OCCURS DEPENDING ON, level 66/88 modeling, free-format support, and config-driven copybook resolution.

## Delivered

- Group-level USAGE inheritance and SYNC/SYNCHRONIZED slack-byte layout in copybooks.
- OCCURS DEPENDING ON dependent-object capture.
- Level 88 condition names (with VALUE lists) and level 66 RENAMES overlay spans.
- Free-format copybooks: `>>` directives, `*>` floating comments, free continuations, pre-column-8 declarations.
- `copybook_search_dirs()` / `resolve_copybook()`: peacobol.json "copybooks" directories (beneath-root, non-symlink) drive assurance layouts and copy-graph resolution.

## Validation summary

- The full automated test suite passes on Python 3.10, 3.11, and 3.12, including the new 1.5.0 parser-depth tests.

## Boundary

No network connection, no job submission, and no public-key release signing is performed. Signing uses a local environment-held HMAC key.

# PeaCOBOL 1.4.0 Release Notes

## Release theme

**Compatibility & Headless Core**

This release follows a full codebase audit. The declared Python ≥3.10 support is now real (the loopback server previously used 3.12-only f-string syntax and failed to import on 3.10/3.11), the package core and CLI no longer import Tkinter eagerly so they run headless, `python -m peacobol` dispatches to the CLI, the version has a single source of truth, and audit appends no longer scan the whole log.

## Delivered

- Python 3.10/3.11/3.12 compatibility verified by a grammar-parsing regression test over every module; full suite green on all three versions.
- Lazy GUI loading (PEP 562): `import peacobol`, `peacobol.cli`, `peacobol.core`, and `peacobol.server` import without Tkinter.
- `peacobol version` command; `python -m peacobol <command>` CLI dispatch.
- Single-source versioning via `peacobol/_version.py` with dynamic pyproject metadata.
- Audit tail reads (constant-time head-hash lookup) and the `auth.py` root-destruction fix.
- Future roadmap through 2.0 published in `ROADMAP.md`.

## Validation summary

- The full automated test suite passes on Python 3.10, 3.11, and 3.12, including the new 1.4.0 audit-regression tests.

## Boundary

No network connection, no job submission, and no public-key release signing is performed. Signing uses a local environment-held HMAC key.

# PeaCOBOL 1.3.0 Release Notes

## Release theme

**Release Evidence Alignment**

This release aligns the release-evidence surface to the validated release-evidence foundation and regenerates the release artifacts.

## Delivered

- Version alignment across package metadata, runtime version, GUI title, loopback server header, launchers, automated tests, and signed-release identifiers.
- Release artifacts regenerated for the validated release-evidence foundation.

## Validation summary

- The full automated test suite passes, including release-evidence and signed-release tests for 1.3.0.

## Boundary

No network connection, no job submission, and no public-key release signing is performed. Signing uses a local environment-held HMAC key.

# PeaCOBOL 1.2.0 Release Notes

## Release theme

**Release Evidence Automation**

This release adds automated release evidence bundle generation integrated with signed release workflows.

## Delivered

- Automated release evidence bundle generation integrated with signed release workflows.

## Validation summary

- The full automated test suite passes.

## Boundary

No network connection, no job submission, and no public-key release signing is performed. Signing uses a local environment-held HMAC key.

# PeaCOBOL 1.1.1 Release Notes

## Release theme

**Release Evidence Patch**

This release aligns the package version with the validated release-evidence foundation and regenerates the release artifacts.

## Delivered

- Version alignment and regenerated release artifacts for the validated release-evidence foundation.

## Validation summary

- The full automated test suite passes.

## Boundary

No network connection, no job submission, and no public-key release signing is performed. Signing uses a local environment-held HMAC key.

# PeaCOBOL 1.1.0 Release Notes

## Release theme

**Validation and Release Evidence**

This release adds assembled release evidence bundles and automated release validation gates while deliberately keeping all analysis, evidence, and signing local.

## Delivered

- Release evidence bundle assembly from scan reports, SBOM, attestations, and immutable exports into a single archive.
- Release validation gates: version consistency, launcher syntax, and packaging checks before a release is tagged.

## Validation summary

- The full automated test suite passes, including the release-evidence tests.

## Boundary

No network connection, no job submission, and no public-key release signing is performed. Signing uses a local environment-held HMAC key.

# PeaCOBOL 1.0.0 Release Notes

## Release theme

**Release Hardening Foundations**

This release adds reproducible rules-integrity manifests, CI tamper-detection commands, and an HMAC-signed immutable release workflow while deliberately keeping all analysis, evidence, and signing local.

## Delivered

- Rules integrity manifests: every scan and assurance report embeds `rules_manifest_hash`, a reproducible hash of the rule-definition sources.
- `peacobol rules-manifest` / `rules-verify` CLI commands for CI tamper detection.
- Signed release workflow: `peacobol sign-release` produces an immutable archive plus HMAC-SHA256 envelope; `verify-release` checks signature *and* archive bytes.
- Release envelopes require `PEACOBOL_ATTESTATION_KEY` (>= 32 bytes) and reject whitespace-bearing release names.

## Validation summary

- The full automated test suite passes, including the release-hardening tests for rules integrity and signed-release verification.

## Boundary

No network connection, no job submission, and no public-key release signing is performed. Signing uses a local environment-held HMAC key.

# PeaCOBOL 0.7.0 Release Notes

## Release theme

**Enterprise Integration Foundations**

This release adds static enterprise inventories, guarded offline integration plans, supply-chain evidence, and one-click GUI launchers while deliberately keeping remote submission outside the application.

## Delivered

- Db2 DDL/copybook compatibility analysis and incompatibility gate.
- Db2, CICS, and MQ resource inventories.
- HTTPS, role, allow-list, and vault-reference validation for dry-run Zowe/zOSMF submission plans.
- CycloneDX-style SBOM output.
- In-toto-style local attestations with optional strong HMAC signing and verification.
- Reproducible content-addressed evidence archives.
- Dry-run retention planning.
- Enterprise resource, DB2, and SBOM GUI workbenches.
- Windows `start.bat`, native Linux `start-linux.sh`, and WSL `start-linux.bat` launchers.

## Validation summary

- 105 automated tests pass: 92 retained tests and 13 new 0.7.0 tests.
- Python source compilation and Linux launcher syntax checks pass.
- Tests cover DB2 compatibility, resource inventories, submission dry-runs, supply-chain output, and archive integrity.
- End-to-end CLI validation covers incompatibility gates, inventory hashes, submission dry-runs, supply-chain output, and archive integrity.
- Independent security review found no vulnerabilities, and correctness certification found no significant issues after remediation.

## Boundary

No enterprise network connection or mainframe job submission is performed. All enterprise features in this release are local analysis, evidence, or validation plans.

# PeaCOBOL 0.6.0 Release Notes