"""Offline controls and the installed IP1/IP2 cases. No site arguments."""
import importlib
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))


class Installation(unittest.TestCase):
    def setUp(self):
        self.assertTrue((HERE / "run.py").is_file(), "installed qualification launcher missing")
        self.runner = importlib.import_module("installed.run")

    def inventory(self):
        return [dict(role=role, app="open_"+role, version="0.1.0",
                     site=f"s{i}.localhost", ledger=str(i), redis=str(i),
                     tables=23, network=str(i), pid=str(i), mount=str(i), ipc=str(i),
                     token=str(i), retired=True, digest=self.runner.PACKAGES[role],
                     pair=str(i//2), key=str(i//2), link=str(i//2), tenant=str(i//2),
                     scope=str(i//2), link_key="LK"+str(i//2),
                     facts=self.runner.FACTS, link_pin=self.runner.LINK,
                     mapping=self.runner.MAPPING)
                for i, role in enumerate(("chart", "practice")*3)]

    def test_exact_inventory(self):
        rows = self.inventory()
        self.runner.check_sites(rows)
        for invalid in ([], rows[:-1], rows + rows[:1], rows[::-1]):
            with self.assertRaises(ValueError):
                self.runner.check_sites(invalid)

    def test_distinct_sites(self):
        for field in ("site", "ledger", "redis", "network", "pid", "ipc", "mount", "token"):
            with self.subTest(field=field), self.assertRaises(ValueError):
                rows = self.inventory()
                rows[3][field] = rows[0][field]
                self.runner.check_sites(rows)

    def test_distinct_relationships(self):
        for field in ("key", "link", "pair", "tenant"):
            with self.subTest(field=field), self.assertRaises(ValueError):
                rows = self.inventory()
                rows[4][field] = rows[5][field] = rows[0][field]
                self.runner.check_sites(rows)

    def test_peer_subject_mismatch(self):
        for field in ("scope", "link_key"):
            with self.subTest(field=field), self.assertRaises(ValueError):
                rows = self.inventory()
                rows[1][field] = "different"
                self.runner.check_sites(rows)

    def test_refuse_mismatch(self):
        for field, value in (("version", "0.0.0"), ("retired", 1), ("role", "practice"),
                             ("tables", 22), ("digest", "modified"), ("app", "simulator"),
                             ("key", "foreign"), ("link", "foreign"), ("facts", "1.0"),
                             ("link_pin", "other"), ("mapping", "other"), ("token", "")):
            with self.subTest(field=field), self.assertRaises(ValueError):
                rows = self.inventory()
                rows[0][field] = value
                self.runner.check_sites(rows)

    def test_false_success_and_redaction(self):
        cases = self.runner.CASES
        self.assertTrue(cases)
        self.assertIn("test_activation", cases)
        self.assertIn("test_foreign_relationship", cases)
        ordered = sorted(cases)
        self.assertEqual(self.runner.count(ordered), len(cases))
        for invalid in (ordered[1:], ordered+ordered[:1], ordered+["synthetic-sensitive"]):
            with self.assertRaises(ValueError) as caught:
                self.runner.count(invalid)
            self.assertNotIn("synthetic-sensitive", str(caught.exception))

    def test_pinned_sources(self):
        with self.assertRaises(ValueError):
            self.runner.verify_package("chart", {"open_chart/hooks.py": b"synthetic"})
        with self.assertRaises(ValueError):
            self.runner.verify_package("practice", {"../open_practice/__init__.py": b""})

    def test_untrusted_source_location(self):
        with self.assertRaises(ValueError):
            self.runner.package(HERE, "practice")
        with self.assertRaises(ValueError):
            self.runner.package(HERE, "other")

    def test_interrupted_installation(self):
        stopped = []
        with patch.object(self.runner.launcher, "cleanup", side_effect=stopped.extend):
            with self.assertRaises(InterruptedError):
                with self.runner.pool() as active:
                    active["first"] = object()
                    active["second"] = object()
                    raise InterruptedError
        self.assertEqual([name for name, _ in stopped], ["second", "first"])


if __name__ == "__main__":
    unittest.main()
