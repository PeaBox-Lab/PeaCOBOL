"""Assurance-depth tests for 1.6.0.

Covers the 1.6.0 roadmap items:
- inter-procedural taint: external input accepted in a caller is
  seeded into a resolved CALL target and flagged at sensitive use;
- PERFORM ... THRU ranges: taint summaries from performed paragraphs
  (including ACCEPTs) reach statements after the PERFORM;
- EVALUATE blocks count as conditional scope for taint-kill purposes;
- findings baselines: fingerprint persistence, known/new accounting,
  gate evaluation on new findings only (--baseline / --baseline-out);
- SARIF partialFingerprints matching the baseline fingerprint;
- incremental scan cache: content-hash hits, corruption tolerance,
  and invalidation on source change.
"""

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from peacobol.assurance import analyze_assurance, apply_baseline, finding_fingerprint
from peacobol.cli import main as cli_main
from peacobol.core import scan_project
from peacobol.sarif import to_sarif


def program(root: Path, name: str, text: str) -> Path:
    path = root / "src" / f"{name}.cbl"
    path.write_text(text, encoding="utf-8")
    return path


class PerformThruTaintTests(unittest.TestCase):
    def test_accept_in_performed_range_reaches_later_divide(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "src").mkdir()
            program(root, "MAIN",
                "       IDENTIFICATION DIVISION.\n"
                "       PROGRAM-ID. MAIN.\n"
                "       PROCEDURE DIVISION.\n"
                "       START-PARA.\n"
                "           PERFORM READ-INPUT THRU PROCESS-INPUT\n"
                "           DIVIDE AMOUNT BY RATIO\n"
                "           GOBACK.\n"
                "       READ-INPUT.\n"
                "           ACCEPT AMOUNT.\n"
                "       PROCESS-INPUT.\n"
                "           MOVE 2 TO RATIO.\n")
            report = analyze_assurance(root)
            self.assertTrue(any(item["rule"] == "PC503" for item in report["findings"]))
            self.assertTrue(any(edge["type"] == "perform-thru" and edge["to"] == "PROCESS-INPUT" for edge in report["control_flow"]))


class EvaluateScopeTests(unittest.TestCase):
    def test_conditional_overwrite_inside_evaluate_keeps_taint(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "src").mkdir()
            program(root, "MAIN",
                "       IDENTIFICATION DIVISION.\n"
                "       PROGRAM-ID. MAIN.\n"
                "       PROCEDURE DIVISION.\n"
                "           ACCEPT AMOUNT\n"
                "           EVALUATE TRUE\n"
                "               WHEN TRUE\n"
                "                   MOVE 0 TO AMOUNT\n"
                "           END-EVALUATE\n"
                "           DIVIDE 10 BY AMOUNT\n"
                "           GOBACK.\n")
            report = analyze_assurance(root)
            self.assertTrue(any(item["rule"] == "PC503" for item in report["findings"]))


class InterproceduralTaintTests(unittest.TestCase):
    def test_call_target_seeded_with_caller_taint(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "src").mkdir()
            program(root, "MAIN",
                "       IDENTIFICATION DIVISION.\n"
                "       PROGRAM-ID. MAIN.\n"
                "       PROCEDURE DIVISION.\n"
                "           ACCEPT AMOUNT\n"
                "           CALL 'SUBPROG'\n"
                "           GOBACK.\n")
            program(root, "SUB",
                "       IDENTIFICATION DIVISION.\n"
                "       PROGRAM-ID. SUBPROG.\n"
                "       PROCEDURE DIVISION.\n"
                "           DIVIDE 100 BY AMOUNT\n"
                "           GOBACK.\n")
            report = analyze_assurance(root)
            self.assertTrue(any(
                item["rule"] == "PC503" and item["file"].endswith("SUB.cbl")
                for item in report["findings"]
            ))
            self.assertIn("AMOUNT", report["interprocedural"]["entry_taint"]["SUBPROG"])
            self.assertTrue(any(
                flow["flow"] == "tainted-call" and flow["from"] == "MAIN" and flow["to"] == "SUBPROG"
                for flow in report["data_flow"]
            ))


class BaselineTests(unittest.TestCase):
    def _project(self, root: Path) -> Path:
        (root / "src").mkdir()
        return program(root, "MAIN",
            "       IDENTIFICATION DIVISION.\n"
            "       PROGRAM-ID. MAIN.\n"
            "       PROCEDURE DIVISION.\n"
            "           GO TO DONE\n"
            "       DONE.\n"
            "           GOBACK.\n")

    def test_apply_baseline_known_findings_do_not_block(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self._project(root)
            report = analyze_assurance(root, "high")
            self.assertFalse(report["ok"])
            fingerprints = {finding_fingerprint(finding) for finding in report["findings"]}
            fresh = analyze_assurance(root, "high")
            apply_baseline(fresh, fingerprints)
            self.assertTrue(fresh["ok"])
            self.assertEqual(fresh["baseline"]["known"], len(fresh["findings"]))
            self.assertEqual(fresh["baseline"]["new"], 0)
            self.assertTrue(all(f["baseline_status"] == "known" for f in fresh["findings"]))

    def test_cli_baseline_out_and_baseline_gate(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = self._project(root)
            baseline = root / "baseline.json"
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cli_main(["--no-audit", "assure", str(root), "--fail-on", "high", "--baseline-out", str(baseline)]), 3)
            data = json.loads(baseline.read_text(encoding="utf-8"))
            self.assertEqual(data["schema"], "peacobol-findings-baseline-1")
            self.assertTrue(data["findings"])
            # Unchanged project passes against its baseline despite the gate.
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cli_main(["--no-audit", "assure", str(root), "--fail-on", "high", "--baseline", str(baseline)]), 0)
            # A new high-severity finding (PC201) blocks again.
            source.write_text(source.read_text(encoding="utf-8").replace("GOBACK.", "DIVIDE 10 BY 2\n           GOBACK."), encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cli_main(["--no-audit", "assure", str(root), "--fail-on", "high", "--baseline", str(baseline)]), 3)

    def test_cli_baseline_flags_are_exclusive(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self._project(root)
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                result = cli_main(["--no-audit", "assure", str(root), "--baseline", "a.json", "--baseline-out", "b.json"])
            self.assertEqual(result, 2)


class SarifFingerprintTests(unittest.TestCase):
    def test_partial_fingerprints_match_baseline_fingerprints(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "src").mkdir()
            program(root, "MAIN",
                "       IDENTIFICATION DIVISION.\n"
                "       PROGRAM-ID. MAIN.\n"
                "       PROCEDURE DIVISION.\n"
                "           GO TO DONE\n"
                "       DONE.\n"
                "           GOBACK.\n")
            report = analyze_assurance(root)
            sarif = to_sarif(report)
            results = sarif["runs"][0]["results"]
            self.assertTrue(results)
            expected = {finding_fingerprint(finding) for finding in report["findings"]}
            actual = {result["partialFingerprints"]["peacobolFindingSha256"] for result in results}
            self.assertEqual(actual, expected)


class ScanCacheTests(unittest.TestCase):
    def test_cache_round_trip_corruption_and_invalidation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "src").mkdir()
            source = program(root, "MAIN",
                "       IDENTIFICATION DIVISION.\n"
                "       PROGRAM-ID. MAIN.\n"
                "       PROCEDURE DIVISION.\n"
                "           GOBACK.\n")
            first = scan_project(root)
            cache_path = root / ".peacobol" / "scan-cache.json"
            self.assertTrue(cache_path.is_file())
            # Second scan (cache hit) returns an identical report.
            self.assertEqual(scan_project(root), first)
            # A corrupt cache is ignored, never fatal.
            cache_path.write_text("not json", encoding="utf-8")
            self.assertEqual(scan_project(root), first)
            # Editing the source invalidates the cached entry.
            source.write_text(source.read_text(encoding="utf-8").replace("GOBACK.", "GO TO DONE\n       DONE.\n           GOBACK."), encoding="utf-8")
            changed = scan_project(root)
            self.assertTrue(any(f["rule"] == "PC001" for f in changed["findings"]))
            self.assertNotEqual(changed["findings"], first["findings"])


if __name__ == "__main__":
    unittest.main()
