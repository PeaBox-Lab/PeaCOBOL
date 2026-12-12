"""Enterprise evidence & signing tests for 1.7.0.

Covers the 1.7.0 roadmap items:
- Ed25519 public-key release signing (peacobol[signing] extra):
  keygen, key-id-pinned envelopes, archive/signature verification;
- SLSA-style provenance in sign-release and attest predicates;
- CycloneDX SBOM validation (sbom-verify) and content-sensitive serials;
- submission-plan expiry timestamps and HMAC approval signatures
  (verify-plan);
- CLI sign-release must not overwrite the archive with the envelope;
- the examples/estate validation corpus end-to-end (scan, assure,
  db2-check, spool diagnostics).
"""

import contextlib
import copy
import io
import json
import os
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from peacobol.assurance import analyze_assurance
from peacobol.cli import main as cli_main
from peacobol.core import scan_project
from peacobol.enterprise import db2_compatibility, submission_plan, verify_submission_plan
from peacobol.spool import parse_spool
from peacobol.supplychain import (
    attest,
    generate_signing_keypair,
    sbom,
    sign_release,
    sign_release_ed25519,
    validate_sbom,
    verify_release,
)

try:
    import cryptography  # noqa: F401
    HAVE_CRYPTOGRAPHY = True
except ImportError:
    HAVE_CRYPTOGRAPHY = False

REPO_ROOT = Path(__file__).resolve().parent.parent
ESTATE = REPO_ROOT / "examples" / "estate"
HMAC_KEY = "release-key-that-is-definitely-32-bytes-long"


@contextlib.contextmanager
def env(**values):
    with mock.patch.dict(os.environ, {}, clear=False):
        for key, value in values.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        yield


def run_cli(argv):
    stdout = io.StringIO()
    stderr = io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        result = cli_main(argv)
    return result, stdout.getvalue(), stderr.getvalue()


class ProvenanceTests(unittest.TestCase):
    def test_sign_release_statement_has_slsa_provenance(self):
        with tempfile.TemporaryDirectory() as directory, env(PEACOBOL_ATTESTATION_KEY=HMAC_KEY):
            root = Path(directory)
            report = root / "scan.json"
            report.write_text('{"ok": true}', encoding="utf-8")
            envelope = sign_release([report], root / "release.tar.gz", "REL-1")
            predicate = envelope["statement"]["predicate"]
            deps = predicate["buildDefinition"]["resolvedDependencies"]
            self.assertEqual([dep["uri"] for dep in deps], ["evidence/scan.json"])
            self.assertEqual(predicate["runDetails"]["builder"]["id"], "peacobol-local")
            self.assertEqual(predicate["runDetails"]["metadata"]["invocationId"], predicate["export_id"])
            # Legacy keys retained for compatibility.
            self.assertEqual(predicate["releaseName"], "REL-1")

    def test_attest_predicate_has_provenance(self):
        with tempfile.TemporaryDirectory() as directory:
            subject = Path(directory) / "artifact.bin"
            subject.write_bytes(b"payload")
            envelope = attest(subject)
            predicate = envelope["statement"]["predicate"]
            self.assertIn("buildDefinition", predicate)
            self.assertEqual(predicate["runDetails"]["builder"]["id"], "peacobol-local")


@unittest.skipUnless(HAVE_CRYPTOGRAPHY, "requires peacobol[signing] (cryptography)")
class Ed25519SigningTests(unittest.TestCase):
    def _key_files(self, root: Path):
        private_pem, public_pem, key_id = generate_signing_keypair()
        private = root / "signing-private.pem"
        public = root / "signing-public.pem"
        private.write_bytes(private_pem)
        public.write_bytes(public_pem)
        return private, public, key_id

    def test_sign_and_verify_round_trip(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            private, public, key_id = self._key_files(root)
            report = root / "scan.json"
            report.write_text('{"ok": true}', encoding="utf-8")
            archive = root / "release.tar.gz"
            with env(PEACOBOL_SIGNING_PRIVATE_KEY_FILE=str(private), PEACOBOL_SIGNING_PUBLIC_KEY_FILE=str(public)):
                envelope = sign_release_ed25519([report], archive, "PeaCOBOL-1.7.0")
                self.assertEqual(envelope["signature_algorithm"], "Ed25519")
                self.assertEqual(envelope["key_id"], key_id)
                self.assertTrue(verify_release(envelope, archive)["ok"])

    def test_altered_archive_and_wrong_key_fail(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            private, public, _key_id = self._key_files(root)
            _priv2, other_public_pem, _other_id = generate_signing_keypair()
            other_public = root / "other-public.pem"
            other_public.write_bytes(other_public_pem)
            report = root / "scan.json"
            report.write_text('{"ok": true}', encoding="utf-8")
            archive = root / "release.tar.gz"
            with env(PEACOBOL_SIGNING_PRIVATE_KEY_FILE=str(private), PEACOBOL_SIGNING_PUBLIC_KEY_FILE=str(public)):
                envelope = sign_release_ed25519([report], archive, "REL-2")
            with env(PEACOBOL_SIGNING_PUBLIC_KEY_FILE=str(other_public)):
                result = verify_release(envelope, archive)
                self.assertFalse(result["ok"])
                self.assertIn("key_id", result["error"])
            with env(PEACOBOL_SIGNING_PUBLIC_KEY_FILE=str(public)):
                archive.write_bytes(archive.read_bytes() + b"tampered")
                self.assertFalse(verify_release(envelope, archive)["ok"])

    def test_keygen_cli_refuses_overwrite(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            private = root / "k.pem"
            public = root / "k.pub"
            argv = ["--no-audit", "keygen", "--private-out", str(private), "--public-out", str(public)]
            result, stdout, _stderr = run_cli(argv)
            self.assertEqual(result, 0)
            payload = json.loads(stdout)
            self.assertEqual(payload["algorithm"], "Ed25519")
            self.assertTrue(private.is_file() and public.is_file())
            # Key material itself is never printed.
            self.assertNotIn("BEGIN PRIVATE KEY", stdout)
            result2, _out2, _err2 = run_cli(argv)
            self.assertEqual(result2, 2)


class CliSignReleaseTests(unittest.TestCase):
    def test_cli_sign_release_leaves_archive_intact(self):
        with tempfile.TemporaryDirectory() as directory, env(PEACOBOL_ATTESTATION_KEY=HMAC_KEY):
            root = Path(directory)
            report = root / "scan.json"
            report.write_text('{"ok": true}', encoding="utf-8")
            archive = root / "release.tar.gz"
            result, stdout, _stderr = run_cli([
                "--no-audit", "sign-release", str(report),
                "--release-name", "PeaCOBOL-1.7.0", "-o", str(archive),
            ])
            self.assertEqual(result, 0)
            self.assertTrue(archive.is_file())
            self.assertEqual(archive.read_bytes()[:2], b"\x1f\x8b")  # gzip archive, not JSON
            envelope = json.loads(stdout)
            self.assertEqual(envelope["signature_algorithm"], "HMAC-SHA256")
            envelope_path = root / "envelope.json"
            envelope_path.write_text(stdout, encoding="utf-8")
            verify_result, _out, _err = run_cli([
                "--no-audit", "verify-release", str(envelope_path), str(archive),
            ])
            self.assertEqual(verify_result, 0)


class SbomValidationTests(unittest.TestCase):
    def test_generated_sbom_validates_and_tamper_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "pyproject.toml").write_text('[project]\nname="demo"\nversion="0.1.0"\n', encoding="utf-8")
            (root / "A.txt").write_text("x", encoding="utf-8")
            document = sbom(root)
            self.assertTrue(validate_sbom(document)["ok"], validate_sbom(document)["errors"])
            tampered = copy.deepcopy(document)
            tampered["bom_hash"] = "0" * 64
            result = validate_sbom(tampered)
            self.assertFalse(result["ok"])
            self.assertTrue(any("bom_hash" in error for error in result["errors"]))
            broken = copy.deepcopy(document)
            del broken["bomFormat"]
            self.assertFalse(validate_sbom(broken)["ok"])

    def test_cli_sbom_verify_exit_codes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "pyproject.toml").write_text('[project]\nname="demo"\nversion="0.1.0"\n', encoding="utf-8")
            (root / "A.txt").write_text("x", encoding="utf-8")
            good = root / "sbom.json"
            good.write_text(json.dumps(sbom(root)), encoding="utf-8")
            result, _out, _err = run_cli(["--no-audit", "sbom-verify", str(good)])
            self.assertEqual(result, 0)
            bad = root / "bad.json"
            bad.write_text('{"bomFormat": "nope"}', encoding="utf-8")
            result2, _out2, _err2 = run_cli(["--no-audit", "sbom-verify", str(bad)])
            self.assertEqual(result2, 3)


class SubmissionPlanApprovalTests(unittest.TestCase):
    def _fixture(self, root: Path):
        (root / "JOB.jcl").write_text("//JOB1 JOB\n", encoding="utf-8")
        allowlist = root / "allow.json"
        allowlist.write_text(json.dumps({"systems": {"DEV": {"enabled": True, "url": "https://zos.example.com", "roles": ["developer"]}}}), encoding="utf-8")
        return allowlist

    def test_expiry_and_approval_signature(self):
        with tempfile.TemporaryDirectory() as directory, env(PEACOBOL_ATTESTATION_KEY=HMAC_KEY):
            root = Path(directory)
            allowlist = self._fixture(root)
            now = datetime(2026, 1, 1, tzinfo=timezone.utc)
            plan = submission_plan(root, root / "JOB.jcl", "DEV", allowlist, "developer", "vault://mainframe/dev", expires_days=7, sign=True, now=now)
            self.assertEqual(plan["expires_at"], "2026-01-08T00:00:00+00:00")
            self.assertEqual(plan["approval"]["algorithm"], "HMAC-SHA256")
            self.assertTrue(verify_submission_plan(plan)["ok"])
            tampered = copy.deepcopy(plan)
            tampered["url"] = "https://evil.example.com"
            self.assertFalse(verify_submission_plan(tampered)["ok"])

    def test_unsigned_plan_and_bad_expiry_rejected(self):
        with tempfile.TemporaryDirectory() as directory, env(PEACOBOL_ATTESTATION_KEY=HMAC_KEY):
            root = Path(directory)
            allowlist = self._fixture(root)
            plan = submission_plan(root, root / "JOB.jcl", "DEV", allowlist, "developer", "vault://mainframe/dev")
            result = verify_submission_plan(plan)
            self.assertFalse(result["ok"])
            self.assertFalse(result["signed"])
            with self.assertRaises(ValueError):
                submission_plan(root, root / "JOB.jcl", "DEV", allowlist, "developer", "vault://mainframe/dev", expires_days=0)

    def test_cli_verify_plan_exit_codes(self):
        with tempfile.TemporaryDirectory() as directory, env(PEACOBOL_ATTESTATION_KEY=HMAC_KEY):
            root = Path(directory)
            allowlist = self._fixture(root)
            plan = submission_plan(root, root / "JOB.jcl", "DEV", allowlist, "developer", "vault://mainframe/dev", sign=True)
            plan_path = root / "plan.json"
            plan_path.write_text(json.dumps(plan), encoding="utf-8")
            result, _out, _err = run_cli(["--no-audit", "verify-plan", str(plan_path)])
            self.assertEqual(result, 0)
            tampered = copy.deepcopy(plan)
            tampered["role"] = "release-manager"
            plan_path.write_text(json.dumps(tampered), encoding="utf-8")
            result2, _out2, _err2 = run_cli(["--no-audit", "verify-plan", str(plan_path)])
            self.assertEqual(result2, 3)


class EstateCorpusTests(unittest.TestCase):
    def test_estate_pipeline(self):
        scan = scan_project(ESTATE)
        self.assertEqual(scan["programs"], ["src/INQUIRY.cbl", "src/UPDATE.cbl"])
        self.assertIn("copybooks/CUSTOMER.cpy", scan["copybooks"])

        report = analyze_assurance(ESTATE)
        pc503_files = {finding["file"] for finding in report["findings"] if finding["rule"] == "PC503"}
        self.assertIn("src/INQUIRY.cbl", pc503_files)
        self.assertIn("src/UPDATE.cbl", pc503_files)
        self.assertIn("CUSTOMER-ID", report["interprocedural"]["entry_taint"]["UPDATE-BAL"])

        db2 = db2_compatibility(ESTATE / "copybooks" / "CUSTOMER.cpy", ESTATE / "schema.sql")
        self.assertTrue(db2["ok"], db2["results"])
        self.assertEqual(db2["summary"]["incompatible"], 0)

        spool = parse_spool((ESTATE / "spool" / "failure.log").read_text(encoding="utf-8"))
        self.assertFalse(spool["ok"])
        self.assertEqual(spool["max_return_code"], 8)
        self.assertEqual(spool["abends"][0]["code"], "S0C7")
        self.assertIn("35", [status["code"] for status in spool["file_statuses"]])
        self.assertTrue(any(ref["file"].endswith("INQUIRY.cbl") for ref in spool["source_references"]))


if __name__ == "__main__":
    unittest.main()
