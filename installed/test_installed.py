"""Run on the isolated local builder with the pinned bare peer directory."""
from pathlib import Path
import re
import subprocess
import sys
import unittest


class Installed(unittest.TestCase):
    def test_qualification(self):
        runner = Path(__file__).with_name("run.py")
        self.assertTrue(runner.is_file(), "missing installed peer qualification")
        result = subprocess.run([sys.executable, "-IB", str(runner), str(self.peers)],
                                capture_output=True, timeout=4*750)
        if result.returncode:
            # Permit only stage numbers. Never reflect arbitrary runtime output.
            diagnostic = re.fullmatch(rb"Stopped at ([A-Za-z_]{1,32})(?: ([0-9]{1,4}))?\n",
                                      result.stdout)
            if diagnostic and diagnostic.group(1) in {
                    b"site", b"committed", b"fresh", b"siteio", b"ended", b"control", b"controller",
                    b"screen_cases", b"test_activation", b"test_delivery", b"test_review",
                    b"test_withdrawal", b"observer", b"handoff", b"qualification", b"launcher"}:
                print(diagnostic.group(0).decode().rstrip())
        self.assertEqual(result.returncode, 0)
        self.assertTrue(result.stderr == b"", "unexpected diagnostics")
        self.assertIsNotNone(re.fullmatch(
            rb"Verified 4 independent runs, each with 6 migrated peers, 2 tenant bindings, "
            rb"1 direct control and 1 administration site\. 18 installed cases and removal\.\n",
            result.stdout), "incomplete installed evidence or unapproved output")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("expected private bare peer directory")
    Installed.peers = Path(sys.argv.pop()).resolve(strict=True)
    unittest.main()
