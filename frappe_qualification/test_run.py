"""Negative checks for the isolated installer and the installed app contract."""
from pathlib import Path
import importlib.util
import sys
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))


class Entry(unittest.TestCase):
    def launcher(self):
        self.assertIsNotNone(importlib.util.find_spec("run"), "no independent paired launcher")
        import run
        return run

    def test_pinned(self):
        run = self.launcher()
        self.assertEqual(run.IMAGE, "sha256:70f4af2fbc88f86ea40b1e984c5685a709fe62e06b793f1f688846ae226ef711")
        with self.assertRaises(ValueError):
            run.upload([HERE.parent / "AGENTS.md"])

    def test_no_mounts_or_external_network(self):
        run = self.launcher()
        for args in (run.WEB, run.HUB):
            for flag in ("--rm", "--read-only", "--cap-drop=ALL", "--init=false",
                         "--security-opt=no-new-privileges", "--log-driver=none"):
                self.assertIn(flag, args)
            self.assertFalse(set(args) & {"-v", "--mount", "-p", "--publish", "--privileged"})
        self.assertIn("--network=none", run.HUB)
        self.assertEqual(run.WEB.count("--tmpfs"), 3)

    def test_refuse_lingering_container(self):
        run = self.launcher()
        with patch.object(run, "listed", return_value=True), patch("time.sleep"):
            with self.assertRaises(RuntimeError):
                run.removed("ohh-007-" + "a"*32)

    def test_preflight(self):
        run = self.launcher()
        msg = b"Watchdog armed with disposable canaries"
        for status, marker, elapsed in ((0, msg, 6), (137, b"", 6), (137, msg, 1)):
            with self.assertRaises(RuntimeError):
                run.expiry(status, marker, elapsed)

    def test_envelope(self):
        path = HERE.parent / "exchange_admin/exchange_admin"
        sys.path.insert(0, str(path.parent))
        self.assertIsNotNone(importlib.util.find_spec("exchange_admin.session"),
                             "no pre-normalization boundary for installed requests")
        from exchange_admin.session import arguments
        self.assertEqual(arguments(b'{"operation":"review"}'), {"operation":"review"})
        for body in (b'{"operation":"review","operation":"review"}', b'[]', b'{"cmd":null}',
                     b'{"operation":"review","principal":"other"}',
                     b'{"operation":"draft","revision":true}', b'{"operation":"pause","role":"editor"}',
                     b'{"operation":"pause","digest":null}', b'{"operation":"grant"}',
                     b'{"operation":"retry","revision":1,"delivery_id":"not-id"}'):
            with self.assertRaises(ValueError):
                arguments(body)

    def test_installed_entry_point(self):
        self.assertTrue((HERE.parent / "exchange_admin/exchange_admin/session.py").is_file(),
                        "installed request binding absent")


if __name__ == "__main__":
    unittest.main()
