# PeaCOBOL 0.1.0 Application and Process Audit
## Executive conclusion
The supplied implementation was a functional development preview, but its four-test suite did not exercise its highest-risk claims. The most serious defects were incorrect record layouts for `OCCURS` and `REDEFINES`, non-reproducible evidence after an evidence file existed inside the project, an unconstrained UI path selector, and no durable record of actions. Version 0.2.0 addresses these foundations before remote or regulated integrations are attempted.
## Audited surfaces
| Surface | 0.1.0 finding | Risk | 0.2.0 treatment |
|---|---|---:|---|
| Project initialization | Re-running initialization overwrote the sample program and advertised placeholder profiles as if configured. | Medium | Initialization is idempotent for existing source and emits explicit 0.2 profiles. |
| Doctor | Basic presence check only; no structured recommendations. | Low | Schema and actionable readiness guidance added. |
| Source scan | Scanned generated directories, followed broad recursive input, and allowed comment false positives. | High | Generated/cache/audit directories and symlinks are skipped; file/count limits and comment handling added. |
| Assurance rules | Line heuristics could not understand multiline semantics and had low test coverage. | Medium | Existing rules retained with deterministic boundaries and dynamic-call visibility; deeper flow analysis remains roadmap work. |
| Copybook inspection | Ignored groups and `OCCURS`; assigned a redefining item the next offset instead of its target's offset. | Critical | Hierarchical layout, repeated storage, target validation, and overlay offsets implemented and tested. |
| Record handling | Roadmap capability was absent. | High | COMP-3, display/binary decoding, EBCDIC support, fixed-record conversion, and hex views added. |
| Build | No timeout, output collisions by stem, no copybook include paths, and unbounded captured diagnostics. | High | Timeouts, relative targets, include paths, and diagnostic caps implemented without shell execution. |
| Evidence | Included prior evidence files, absolute project path, environment-specific doctor data, and potentially generated content. | High | Stable project identity, generated-content exclusions, explicit output exclusion, sorted inventory, and manifest hash added. |
| CLI output | Direct writes were not atomic and failures were not structured. | Medium | Atomic UTF-8 writes and structured error output added. |
| Action auditing | No record of who ran which operation or whether it succeeded. | High | Every CLI action and UI scan produces a hash-chained local event; verification detects tampering. |
| Local UI | Accepted arbitrary local paths, had no root boundary, and lacked browser hardening headers. | High | Administrator-selected root, traversal rejection, CSP, nosniff, and no-referrer headers added. |
| Test process | Four tests covered only storage, a flat copybook, one scan signal, and file creation. | High | Coverage expanded across layouts, codecs, evidence, audit integrity, exclusions, initialization, and compiler absence. |
## Remaining limitations
\- The analyzer remains a deterministic text analyzer, not a standards-complete COBOL parser.
\- `OCCURS DEPENDING ON`, level 66 RENAMES, level 88 condition names, national data, and all edited PIC combinations are not fully modeled.
\- Binary endianness and compiler-specific representation can vary by platform and must become profile-driven.
\- Audit logs are tamper-evident but not signed or stored immutably; an administrator with filesystem access can replace the entire log.
\- Local build isolation is not a sandbox. Compilation should run in a constrained worker before processing untrusted projects.
\- The UI has no authentication because it remains loopback-only. Authentication is required before any shared binding.
\- No IBM Enterprise COBOL, z/OSMF, Zowe, Db2, CICS, or MQ environment was available in the supplied context, so those integrations were neither implemented nor claimed as validated.

## 1.4.0 update — Compatibility & Headless Core audit

A full re-audit at 1.3.0 (139 tests collected) found the security model intact but the compatibility story broken. All findings below are addressed in 1.4.0, with regression tests in `tests/test_release_140.py`.

| Surface | 1.3.0 finding | Risk | 1.4.0 treatment |
|---|---|---:|---|
| Python floor | `server.py` used a 3.12-only f-string (nested double quotes); the package failed to import on 3.10/3.11 despite `requires-python >= 3.10`. | Critical | Checklist HTML precomputed; every module must parse under the 3.10 grammar (test-enforced). Suite green on 3.10/3.11/3.12. |
| Package imports | `peacobol/__init__.py` and `cli.py` eagerly imported the Tkinter GUI, breaking headless CLI use and pulling desktop libraries into the attack surface. | High | PEP 562 lazy GUI exports; CLI no longer imports `gui` at all. Subprocess test asserts `tkinter` is absent from `sys.modules`. |
| Module entry point | `python -m peacobol doctor` launched the GUI and ignored argv. | High | `__main__` delegates to the CLI dispatcher when arguments are present; bare invocation still launches the GUI. |
| Version handling | Version literal duplicated across ~10 files; releases 1.1.1–1.3.0 were bump-only. | Medium | `peacobol/_version.py` is the single source; pyproject metadata is dynamic; GUI/server/project scaffolding read it from there. |
| Legacy auth | `auth.authenticate()` destroyed the parent root in `finally` and accepted any credentials; it was also imported but never called by the GUI. | Medium | Root is restored (`deiconify`), empty credentials rejected, module documented as legacy/unused; GUI import removed. |
| Audit performance | `_last_hash` scanned the entire log on every append — O(n) per event, O(n²) over a log's life. | Medium | Tail-only backward block read under the same lock; chain semantics unchanged, blank-line tolerant. |
| Packaging | Deprecated `license` table (build warning), no pytest config, duplicate/mis-ordered ROADMAP entries. | Low | SPDX license string, keywords/classifiers, `[tool.pytest.ini_options]`; ROADMAP rewritten with a forward plan to 2.0. |
| SBOM version | `_version()` free-form line scan would mis-read a dynamic-version pyproject. | Low | Quote-anchored parse of the *target* project first; package-version fallback only for PeaCOBOL itself. |

### Still open (see ROADMAP.md)

- Parser depth: free-format COBOL, group-USAGE inheritance, `SYNC` slack, `OCCURS DEPENDING ON`, level 66/88 modeling.
- No CI workflow, linter, or type checker is configured yet; the suite is the only gate.
- Signing remains shared-secret HMAC; public-key (SLSA-style) signing is a 1.7 theme. **Addressed in 1.7.0**: Ed25519 via the optional `peacobol[signing]` extra with key-id pinning, SLSA-style provenance predicates, plus the CLI `sign-release` archive-overwrite fix found while adding signing tests.
- Analyzer remains regex/heuristic based — assurance findings are review signals, not proof.

### 1.5.0 follow-up

The parser-depth items above are addressed in 1.5.0: group USAGE inheritance, SYNC slack alignment, OCCURS DEPENDING ON capture, level 66 RENAMES spans, level 88 condition names, free-format copybook input, and config-driven copybook resolution (with regression tests in `tests/test_release_150.py`). IBM dialect golden fixtures and a fuzz corpus remain open (tracked under 1.6–1.8 in `ROADMAP.md`).
