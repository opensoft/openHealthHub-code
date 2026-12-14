"""Launcher isolation tests use no daemon, credentials or host mounts."""
import importlib.util
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import unittest

module = importlib.util.spec_from_file_location("delivery", Path(__file__).with_name("delivery.py"))
delivery = importlib.util.module_from_spec(module)
module.loader.exec_module(delivery)


class Launch(unittest.TestCase):
    def test_interrupted_launch_removes_only_its_created_container(self):
        calls = []

        def run(cmd, **options):
            calls.append(cmd)
            if cmd[1] == "run":
                self.assertIn("--network=none", cmd)
                self.assertIn("--read-only", cmd)
                raise OSError("test disconnect")
            if cmd[1] == "ps":
                return SimpleNamespace(stdout="a" * 64 + "\n", returncode=0)
            return SimpleNamespace(returncode=0, stdout="")

        with patch.object(delivery.subprocess, "run", run):
            with self.assertRaises(OSError):
                delivery.preflight("sha256:" + "b" * 64)
        self.assertTrue(any(c[1] == "rm" and c[-1] == "a" * 64 for c in calls))
        search = next(c for c in calls if c[1] == "ps")
        self.assertIn("status=created", search)
        self.assertIn("ancestor=sha256:" + "b" * 64, search)
        name = calls[0][calls[0].index("--name") + 1]
        self.assertIn("name=^/" + name + "$", search)


if __name__ == "__main__":
    unittest.main()
