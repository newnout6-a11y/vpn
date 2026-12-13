"""Unit tests for check-coverage.py (Rust 2.0 acceptance suite validator)."""
import importlib.util
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().with_name("check-coverage.py")
spec = importlib.util.spec_from_file_location("traceability", SCRIPT)
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)

GOOD_CASE = """# 01. Тест

### AT-01-001: Проверка DPAPI
**Уровень:** Auto · **Проверка:** `vpnte-core`
**Оракул:**
- Секреты зашифрованы.
"""


class AcceptanceSuiteCheck(unittest.TestCase):
    def test_valid_suite_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "01-core.md").write_text(GOOD_CASE, encoding="utf-8")
            report = audit.collect_suites(Path(tmp), {"vpnte-core"})
            self.assertEqual(report["test_count"], 1)
            self.assertEqual(report["referenced_crates"], ["vpnte-core"])

    def test_rejects_duplicate_ids_and_wrong_group(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad_group = GOOD_CASE.replace("AT-01-001", "AT-02-001")
            (Path(tmp) / "01-core.md").write_text(bad_group, encoding="utf-8")
            with self.assertRaises(ValueError):
                audit.collect_suites(Path(tmp), {"vpnte-core"})

            dup = GOOD_CASE + "\n" + GOOD_CASE.split("\n", 2)[2]
            (Path(tmp) / "01-core.md").write_text(dup, encoding="utf-8")
            with self.assertRaises(ValueError):
                audit.collect_suites(Path(tmp), {"vpnte-core"})

    def test_rejects_missing_oracle_or_meta(self):
        with tempfile.TemporaryDirectory() as tmp:
            no_oracle = GOOD_CASE.replace("**Оракул:**\n- Секреты зашифрованы.\n", "")
            (Path(tmp) / "01-core.md").write_text(no_oracle, encoding="utf-8")
            with self.assertRaises(ValueError):
                audit.collect_suites(Path(tmp), {"vpnte-core"})

            no_meta = "### AT-01-001: Без метаданных\n**Оракул:** ок\n"
            (Path(tmp) / "01-core.md").write_text(no_meta, encoding="utf-8")
            with self.assertRaises(ValueError):
                audit.collect_suites(Path(tmp), {"vpnte-core"})

    def test_rejects_unknown_crate_reference(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "01-core.md").write_text(GOOD_CASE, encoding="utf-8")
            with self.assertRaises(ValueError):
                audit.collect_suites(Path(tmp), {"vpnte-winnet"})

    def test_rejects_legacy_electron_markers(self):
        with tempfile.TemporaryDirectory() as tmp:
            legacy = GOOD_CASE + "\n- Проверка BrowserWindow и safeStorage.\n"
            (Path(tmp) / "01-core.md").write_text(legacy, encoding="utf-8")
            with self.assertRaises(ValueError):
                audit.collect_suites(Path(tmp), {"vpnte-core"})

    def test_live_repository_suite_passes(self):
        report = audit.collect_suites()
        self.assertGreaterEqual(report["test_count"], 25)
        self.assertIn("vpnte-winnet", report["referenced_crates"])
        self.assertIn("vpnte-service", report["referenced_crates"])
        self.assertIn("xtask", report["referenced_crates"])


if __name__ == "__main__":
    unittest.main()
