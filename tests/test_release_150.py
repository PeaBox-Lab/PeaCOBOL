"""Parser-depth tests for 1.5.0.

Covers the 1.5.0 roadmap items:
- group-level USAGE inheritance (children without their own USAGE
  clause take the nearest ancestor's usage for storage layout);
- SYNC / SYNCHRONIZED slack-byte alignment (LEFT and RIGHT);
- OCCURS ... DEPENDING ON capture;
- level 88 condition names attached to their item;
- level 66 RENAMES modeled as an overlay span;
- free-format copybooks (>> directives, *> floating comments,
  free continuation lines, declarations before column 8);
- copybook resolution through peacobol.json "copybooks" dirs.
"""

import json
import tempfile
import unittest
from pathlib import Path

from peacobol.assurance import analyze_assurance
from peacobol.copybook import parse_copybook, record_length
from peacobol.core import copybook_search_dirs, resolve_copybook


def parse(text):
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "T.cpy"
        path.write_text(text, encoding="utf-8")
        return parse_copybook(path)


def child(node, name):
    for item in node.children:
        if item.name == name:
            return item
    raise AssertionError(f"{name} not found under {node.name}")


class GroupUsageInheritanceTests(unittest.TestCase):
    def test_children_inherit_group_comp3(self):
        roots = parse(
            "       01 PACKED-GROUP USAGE COMP-3.\n"
            "           05 AMOUNT PIC 9(5).\n"
            "           05 RATE PIC 9(3)V99.\n"
            "           05 LABEL PIC X(4) USAGE DISPLAY.\n"
        )
        group = roots[0]
        self.assertEqual(child(group, "AMOUNT").usage, "COMP-3")
        self.assertEqual(child(group, "AMOUNT").length, 3)
        self.assertEqual(child(group, "RATE").usage, "COMP-3")
        self.assertEqual(child(group, "RATE").length, 3)
        # An explicit child USAGE overrides the inherited one.
        self.assertEqual(child(group, "LABEL").usage, "DISPLAY")
        self.assertEqual(child(group, "LABEL").length, 4)
        self.assertEqual(record_length(roots), 10)

    def test_nested_inheritance_passes_through_groups(self):
        roots = parse(
            "       01 OUTER USAGE COMP.\n"
            "           05 INNER.\n"
            "               10 VALUE-FIELD PIC 9(4).\n"
        )
        value = child(child(roots[0], "INNER"), "VALUE-FIELD")
        self.assertEqual(value.usage, "COMP")
        self.assertEqual(value.length, 2)


class SyncAlignmentTests(unittest.TestCase):
    def test_sync_left_aligns_offset(self):
        roots = parse(
            "       01 SYNC-REC.\n"
            "           05 TAG PIC X.\n"
            "           05 AMOUNT PIC 9(4) COMP SYNC LEFT.\n"
        )
        amount = child(roots[0], "AMOUNT")
        self.assertEqual(amount.sync, "LEFT")
        self.assertEqual(amount.offset, 2)
        self.assertEqual(amount.length, 2)
        self.assertEqual(record_length(roots), 4)

    def test_synchronized_right_aligns_end(self):
        roots = parse(
            "       01 SYNC-REC.\n"
            "           05 TAG PIC X.\n"
            "           05 AMOUNT PIC 9(9) COMP SYNCHRONIZED RIGHT.\n"
        )
        amount = child(roots[0], "AMOUNT")
        self.assertEqual(amount.sync, "RIGHT")
        self.assertEqual(amount.offset, 4)
        self.assertEqual(amount.length, 4)
        self.assertEqual(record_length(roots), 8)

    def test_display_fields_do_not_align(self):
        roots = parse(
            "       01 SYNC-REC.\n"
            "           05 TAG PIC X.\n"
            "           05 LABEL PIC X(3) SYNC.\n"
        )
        label = child(roots[0], "LABEL")
        self.assertEqual(label.sync, "LEFT")
        self.assertEqual(label.offset, 1)


class OccursDependingOnTests(unittest.TestCase):
    def test_depending_on_object_and_bounds_captured(self):
        roots = parse(
            "       01 TABLE-REC.\n"
            "           05 ENTRY-COUNT PIC 9(4) COMP.\n"
            "           05 ITEMS OCCURS 1 TO 10 TIMES DEPENDING ON ENTRY-COUNT.\n"
            "               10 ITEM-NAME PIC X(6).\n"
        )
        items = child(roots[0], "ITEMS")
        self.assertEqual(items.occurs_min, 1)
        self.assertEqual(items.occurs, 10)
        self.assertEqual(items.occurs_depending_on, "ENTRY-COUNT")
        self.assertEqual(items.total_length, 60)
        self.assertEqual(record_length(roots), 62)


class ConditionNameTests(unittest.TestCase):
    def test_level88_attached_to_item(self):
        roots = parse(
            "       01 STATUS-REC.\n"
            "           05 STATUS-CODE PIC 9(2).\n"
            "               88 ACTIVE-STATUS VALUE 01.\n"
            "               88 INACTIVE-STATUS VALUE 02 03.\n"
            "               88 RANGE-STATUS VALUE 10 THRU 19.\n"
        )
        status = child(roots[0], "STATUS-CODE")
        self.assertEqual(len(roots[0].children), 1)
        names = {entry["name"]: entry["values"] for entry in status.condition_names}
        self.assertEqual(names["ACTIVE-STATUS"], ["01"])
        self.assertEqual(names["INACTIVE-STATUS"], ["02", "03"])
        self.assertEqual(names["RANGE-STATUS"], ["10", "THRU", "19"])
        self.assertEqual(record_length(roots), 2)


class RenamesTests(unittest.TestCase):
    def test_level66_overlay_span(self):
        roots = parse(
            "       01 DATE-REC.\n"
            "           05 MM PIC 9(2).\n"
            "           05 DD PIC 9(2).\n"
            "           05 YY PIC 9(2).\n"
            "           66 FANCY-DATE RENAMES MM THRU YY.\n"
        )
        fancy = child(roots[0], "FANCY-DATE")
        self.assertEqual(fancy.level, 66)
        self.assertEqual(fancy.redefines, "MM")
        self.assertEqual(fancy.renames_thru, "YY")
        self.assertEqual(fancy.offset, 0)
        self.assertEqual(fancy.length, 6)
        self.assertEqual(record_length(roots), 6)


class FreeFormatTests(unittest.TestCase):
    def test_free_format_copybook(self):
        roots = parse(
            ">>SOURCE FORMAT FREE\n"
            "01 FREE-REC.\n"
            "   05 A-CHAR PIC X(3). *> trailing comment\n"
            "   05 B-NUM PIC 9(4) COMP-3.\n"
            "   05 C-TEXT PIC X(2)\n"
            "-    OCCURS 4 TIMES.\n"
        )
        record = roots[0]
        self.assertEqual(child(record, "A-CHAR").offset, 0)
        self.assertEqual(child(record, "A-CHAR").length, 3)
        self.assertEqual(child(record, "B-NUM").offset, 3)
        self.assertEqual(child(record, "B-NUM").length, 3)
        c_text = child(record, "C-TEXT")
        self.assertEqual(c_text.offset, 6)
        self.assertEqual(c_text.occurs, 4)
        self.assertEqual(c_text.total_length, 8)
        self.assertEqual(record_length(roots), 14)


class CopybookResolutionTests(unittest.TestCase):
    def test_configured_dirs_preferred_and_sanitized(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "alt").mkdir()
            (root / "peacobol.json").write_text(
                json.dumps({"copybooks": ["../outside", "alt", "alt"]}), encoding="utf-8"
            )
            (root / "alt" / "SHARED.cpy").write_text(
                "       01 SHARED-REC.\n"
                "           05 SOURCE-FIELD PIC X(9).\n"
                "           05 A-FIELD PIC X(2).\n",
                encoding="utf-8",
            )
            (root / "SHARED.cpy").write_text(
                "       01 SHARED-REC.\n"
                "           05 SOURCE-FIELD PIC X(9).\n"
                "           05 A-FIELD PIC X(20).\n",
                encoding="utf-8",
            )
            (root / "src").mkdir()
            (root / "src" / "PROG.cbl").write_text(
                "       IDENTIFICATION DIVISION.\n"
                "       PROGRAM-ID. PROG.\n"
                "       PROCEDURE DIVISION.\n"
                "           MOVE SOURCE-FIELD TO A-FIELD.\n",
                encoding="utf-8",
            )
            self.assertEqual(copybook_search_dirs(root), [(root / "alt").resolve()])
            self.assertEqual(resolve_copybook(root, "SHARED"), (root / "alt" / "SHARED.cpy").resolve())
            # Assurance layouts come from the configured dir (A-FIELD is
            # 2 bytes there), so the 9-byte MOVE is flagged PC502.
            report = analyze_assurance(root, "none")
            rules = [finding["rule"] for finding in report["findings"]]
            self.assertIn("PC502", rules)


if __name__ == "__main__":
    unittest.main()
