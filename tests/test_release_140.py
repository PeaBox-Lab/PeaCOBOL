"""Audit-regression tests for 1.4.0 (Compatibility & Headless Core).

Covers the findings from the 1.4.0 codebase audit:
- declared ``requires-python >= 3.10`` must be true for every module
  (the 1.3.0 server failed to import on 3.10/3.11);
- ``import peacobol`` and the CLI must not pull in Tkinter;
- ``python -m peacobol <cmd>`` must dispatch to the CLI, not the GUI;
- the package version has a single source of truth;
- audit-log tail reads return the correct head hash.
"""

import ast
import contextlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import peacobol
from peacobol._version import __version__ as SOURCE_VERSION
from peacobol.audit import _last_hash, append_event, verify_log
from peacobol.cli import main as cli_main
from peacobol.core import create_project

REPO_ROOT = Path(__file__).resolve().parent.parent
PACKAGE_DIR = REPO_ROOT / "peacobol"


class Python310GrammarTests(unittest.TestCase):
    def test_all_modules_parse_with_python_310_grammar(self):
        for path in sorted(PACKAGE_DIR.glob("*.py")):
            with self.subTest(module=path.name):
                ast.parse(path.read_text(encoding="utf-8"), filename=str(path), feature_version=(3, 10))


class HeadlessImportTests(unittest.TestCase):
    def test_package_and_cli_import_without_tkinter(self):
        code = (
            "import sys\n"
            "import peacobol, peacobol.cli, peacobol.core, peacobol.server\n"
            "assert 'tkinter' not in sys.modules, 'tkinter imported eagerly'\n"
            "print(peacobol.__version__)\n"
        )
        completed = subprocess.run(
            [sys.executable, "-c", code], capture_output=True, text=True,
            cwd=REPO_ROOT, timeout=60, check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stdout.strip(), SOURCE_VERSION)

    def test_lazy_gui_exports_remain_accessible(self):
        # Accessing a GUI name imports the GUI layer on demand.
        self.assertTrue(hasattr(peacobol, "start_gui"))
        self.assertIn("scan", peacobol.WORKBENCH_KEYS)


class VersionSourceTests(unittest.TestCase):
    def test_version_has_single_source(self):
        self.assertEqual(peacobol.__version__, SOURCE_VERSION)
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory) / "project"
            create_project(project, "project")
            config = json.loads((project / "peacobol.json").read_text(encoding="utf-8"))
            self.assertEqual(config["version"], SOURCE_VERSION)

    def test_cli_version_command(self):
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            result = cli_main(["--no-audit", "version"])
        self.assertEqual(result, 0)
        payload = json.loads(buffer.getvalue())
        self.assertEqual(payload["version"], SOURCE_VERSION)
        self.assertEqual(payload["python"], sys.version.split()[0])


class ModuleDispatchTests(unittest.TestCase):
    def test_python_m_peacobol_dispatches_to_cli(self):
        completed = subprocess.run(
            [sys.executable, "-m", "peacobol", "--no-audit", "doctor"],
            capture_output=True, text=True, cwd=REPO_ROOT, timeout=60, check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        payload = json.loads(completed.stdout)
        self.assertTrue(payload["ready_for_analysis"])


class AuditTailTests(unittest.TestCase):
    def test_last_hash_reads_tail_after_blank_lines(self):
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / ".peacobol" / "audit.jsonl"
            last = None
            for index in range(25):
                last = append_event(log, "scan", "project", "success", {"index": index})
            self.assertEqual(_last_hash(log), last["event_hash"])
            with log.open("a", encoding="utf-8") as handle:
                handle.write("\n\n")
            self.assertEqual(_last_hash(log), last["event_hash"])
            self.assertTrue(verify_log(log)["ok"])


if __name__ == "__main__":
    unittest.main()
