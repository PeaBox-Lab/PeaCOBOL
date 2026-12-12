# Estate validation corpus

A small representative estate used by the 1.7.0 test suite
(`tests/test_release_170.py`) to exercise the full local pipeline:

- `copybooks/CUSTOMER.cpy` — COMP-3 fields + level-88 condition names.
- `src/INQUIRY.cbl` — ACCEPTs `CUSTOMER-ID` inside a PERFORM THRU
  range, CALLs `UPDATE-BAL`, then DIVIDEs by the accepted field.
- `src/UPDATE.cbl` — DIVIDEs by `CUSTOMER-ID` with no local ACCEPT;
  inter-procedural taint seeding from INQUIRY must flag it (PC503).
- `schema.sql` — Db2 DDL matching the copybook field-for-field;
  `db2-check` must report full compatibility.
- `spool/failure.log` — RC=0008 step, S0C7 abend, file status 35,
  and a source reference line for the diagnostics pipeline.

Expected pipeline outcomes are asserted in the test suite; this
corpus is intentionally tiny and deterministic.
