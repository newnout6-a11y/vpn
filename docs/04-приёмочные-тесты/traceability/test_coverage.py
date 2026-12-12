"""Local negative controls for check-coverage.py; no product code or network."""
import contextlib
import importlib.util
import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().with_name("check-coverage.py")
spec = importlib.util.spec_from_file_location("traceability", SCRIPT)
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)


class Links(unittest.TestCase):
    def test_a_single_subcriterion_does_not_credit_its_siblings(self):
        ids = {"AC-SET-AUTO-001.1", "AC-SET-AUTO-001.2"}
        linked = audit.links(ids, {"AT-00-001": "AC-SET-AUTO-001.2"})
        self.assertEqual(linked["AC-SET-AUTO-001.1"], [])
        self.assertEqual(linked["AC-SET-AUTO-001.2"], ["AT-00-001"])

    def test_stems_and_ranges_have_distinct_meanings(self):
        items = {f"AC-A-00{i}.{j}" for i in (1, 2) for j in range(1, 5)}
        trace = {"AT-10-001": "AC-A-001…002", "AT-10-002": "AC-A-001.2…001.4, F-014…F-015"}
        results = audit.links(items, trace)
        self.assertEqual(results["AC-A-001.1"], ["AT-10-001"])
        self.assertEqual(results["AC-A-001.3"], list(trace))
        self.assertEqual(results["AC-A-002.2"], ["AT-10-001"])
        self.assertEqual(results["F-015"], ["AT-10-002"])
        self.assertEqual(results["F-016"], [])

    def test_reversed_or_invalid_references_are_not_silently_lost(self):
        for ref in ("F-025…F-020", "F-211", "AC-X-001…010", "AC-X-001.4…002.1",
                    "AC-X-001…zzz", "AC-X-001.1…001.100000"):
            with self.subTest(ref=ref), self.assertRaises(ValueError):
                audit.links({"AC-X-001.1"}, {"AT-00-001": ref})

    def test_headings_and_summaries_are_not_substitutes_for_a_case_link(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(audit, "ROOT", Path(tmp)):
            for i in range(13):
                case = f"### AT-{i:02d}-001: F-099\n**Трассировка:** F-005 · **Тип:** F-101"
                path = Path(tmp) / f"{i+1:02d}-WP-{i}-demo.md"
                path.write_text("**Покрывает:** F-001…F-210\n" + case, encoding="utf-8")
            data = audit.links(set(), audit.trace_files())
            self.assertEqual(len(data["F-005"]), 13)
            for ref in ("F-001", "F-099", "F-101"):
                self.assertEqual(data[ref], [])
            with path.open("a", encoding="utf-8") as f:
                f.write("\n" + case)
            with self.assertRaises(ValueError):
                audit.trace_files()

    def test_empty_truncated_duplicate_and_stale_inventory_are_not_green(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(audit, "HERE", Path(tmp)):
            folder = Path(tmp) / "src" / "abc"
            folder.mkdir(parents=True)
            (folder / "requirements.md").write_text(
                "* **AC-A-001.1:** A\n* **AC-A-001.2:** B\n", encoding="utf-8"
            )
            with patch.object(audit, "SOURCES", folder.parent):
                a, b = [f"AC-A-001.{n},REQ-A-001,abc\n" for n in (1, 2)]
                for rows in ("", a, a + a, a + b.replace("abc", "wrong"), a + b):
                    path = Path(tmp) / "ac-inventory.csv"
                    path.write_text("ac_id,req_id,feature\n" + rows, encoding="utf-8")
                    if rows == a + b:
                        self.assertEqual(len(audit.inventory()), 2)
                    else:
                        with self.subTest(rows=rows), self.assertRaises(ValueError):
                            audit.inventory()

    def test_strict_and_no_regression_modes(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(audit, "HERE", Path(tmp)), \
             patch.object(audit, "inventory", return_value={"AC-A-001.1"}), \
             patch.object(audit, "trace_files", return_value={"AT-00-001": "F-001…F-210"}), \
             contextlib.redirect_stdout(io.StringIO()):
            path = Path(tmp) / "unlinked.txt"
            path.write_text("AC-A-001.1\n", encoding="utf-8")
            with patch("sys.argv", ["audit"]):
                self.assertEqual(audit.main(), 0)
            with patch("sys.argv", ["audit", "--strict"]):
                self.assertEqual(audit.main(), 1)
            path.write_text("AC-A-001.2\n", encoding="utf-8")
            with patch("sys.argv", ["audit"]):
                self.assertEqual(audit.main(), 1)


if __name__ == "__main__":
    unittest.main()
