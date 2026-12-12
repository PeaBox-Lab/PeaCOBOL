# Compatibility Matrix

Validated locally by the PeaCOBOL test suite. "Validated" means the
automated tests exercise the combination on the maintainer machine;
anything marked otherwise is implemented but **not** validated
against a live environment.

## Python

| Version | Status | Notes |
|---|---|---|
| 3.10 | Validated | Full suite; grammar-parsing regression test enforces 3.10 syntax for every module. |
| 3.11 | Validated | Full suite. |
| 3.12 | Validated | Full suite (primary development interpreter). |
| 3.13 | Validated | Full suite via `unittest` discovery (no pytest installed in the validation env). |
| 3.14+ | Not validated | No code changes expected; treat as untested until CI (1.8.0) confirms. |

## GnuCOBOL compiler (`peacobol build`)

| Environment | Status |
|---|---|
| `cobc` present on PATH | Build path implemented (fixed-arg `subprocess`, `-std=ibm` for ibm dialect, copybook `-I` dirs, hashed manifest). No `cobc` existed in the validation environment, so **compilation itself is unit-tested with mocks only** (`test_missing_compiler_is_clear`, build-manifest tests). |
| `cobc` absent | Graceful structured report (`ok: false`, "Analysis remains available"); all analysis/data tooling unaffected. |

## IBM Enterprise COBOL / z/OS

| Surface | Status |
|---|---|
| JCL generation (`peacobol jcl`) | Implemented and unit-tested for shape/validation; **never run on z/OS** in this project. |
| z/OSMF / Zowe submission | Deliberately dry-run-only plans (`submission-plan`); no network code exists. Live submission is out of scope by design. |
| Db2 / CICS / MQ | Static local analysis only (DDL compatibility, resource inventories). No live connections; validated against fixtures + `examples/estate`. |

## Dialects, encodings, representations (profiles)

| Profile | Encoding | Binary | Dialect | Notes |
|---|---|---|---|---|
| development | ascii | big, signed | default | Portable defaults. |
| release | ascii | big, signed | default | Warning/evidence gates enforced. |
| banking | cp037 (EBCDIC) | big, signed | ibm | Decimal-focused; gates cannot be weakened by project overrides. |
| aerospace | cp037 (EBCDIC) | big, signed | ibm | Strictest finding limits (all severities capped at 0). |

Profile overrides from `peacobol.json` are merged and validated
(allow-listed compiler flags, encodings, byte orders; policy
weakening rejected) — covered by the 0.3.0/0.5.0 test series.

## COBOL source formats

| Format | Status |
|---|---|
| Fixed format (sequence area, area A/B, indicator column) | Validated (continuation handling has dedicated tests). |
| Free format (`>>SOURCE FORMAT FREE`, `*>` comments, free continuations) | Validated since 1.5.0. |
| Copybook features | Nested groups, OCCURS (incl. DEPENDING ON), REDEFINES, RENAMES (66), condition names (88), group USAGE inheritance, SYNC alignment — validated. National (N) usage and all edited-PIC combinations remain partial. |

## Operating systems / launchers

| Platform | Launcher | Status |
|---|---|---|
| Windows | `start.bat` | Validated on the development machine. |
| Linux (native) | `start-linux.sh` | Syntax-checked by tests (`test_launchers_are_present_and_safe`); not run on a live Linux host yet. |
| Windows Subsystem for Linux | `start-linux.bat` | Delegates to `start-linux.sh`; not validated on WSL yet. |
| Headless (no Tkinter/display) | `peacobol` CLI, `peacobol-ui` server | Validated since 1.4.0 (lazy GUI imports; subprocess import test). |

## Signing

| Algorithm | Extra | Status |
|---|---|---|
| HMAC-SHA256 (shared secret, `PEACOBOL_ATTESTATION_KEY`) | none (stdlib) | Validated. Integrity/authenticity between parties sharing the secret; **not** public-key signing. |
| Ed25519 (`peacobol sign-release --ed25519`, `keygen`) | `peacobol[signing]` (`cryptography`) | Validated locally with cryptography 50.x; key-id pinned envelopes. Private keys never leave env/file perms 0600. |
