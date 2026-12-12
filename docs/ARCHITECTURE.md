# Architecture

PeaCOBOL 1.5.0 (Parser Depth) keeps the offline enterprise and supply-chain layer and the headless core from 1.4.0 (single-source version in `peacobol/_version.py`, lazy GUI exports, `python -m peacobol <command>` CLI dispatch), and deepens the copybook parser: group USAGE inheritance, SYNC slack alignment, OCCURS DEPENDING ON, level 66 RENAMES and 88 condition names, free-format input, and copybook resolution through the configured `copybooks` directories in `peacobol.json`. The layers are:

1. **Db2 compatibility engine** compares local DDL columns with computed COBOL field representation.
2. **Resource inventory engine** extracts Db2 object references, CICS commands/resources, and MQ API calls with locations.
3. **Submission-plan validator** verifies a local HTTPS allow-list, target enablement, role membership, vault credential reference, JCL containment, and hashes—but has no network client.
4. **SBOM engine** inventories bounded project files and hashes their contents.
5. **Attestation engine** creates in-toto-style statements and optionally applies strong environment-provided HMAC integrity.
6. **Immutable-export engine** creates reproducible content-addressed archives with normalized metadata.
7. **Retention planner** identifies age-based candidates without deleting anything.
8. **GUI presentation layer** exposes enterprise inventory, DB2 checks, and SBOM alongside the existing seven workbenches.
9. **Launcher layer** starts the existing token-protected loopback GUI without installing dependencies.

Remote submission, credential retrieval, and public-key signing remain outside this trust boundary.
