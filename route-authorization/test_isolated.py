"""Exercise the local supervisor's exit contract without starting the pilot."""
import subprocess
import unittest

import isolated


class WatchdogTest(unittest.TestCase):
    def test_forced_expiry_requires_kill_and_readiness(self):
        # Run the exact timeout flags on one child. The separate namespace
        # preflight remains responsible for proving descendant cleanup.
        command = isolated.watchdog(1)[1:] + [
            "-c", "import time; print('ready', flush=True); time.sleep(10)"
        ]
        result = subprocess.run(command, stdout=subprocess.PIPE, timeout=5)
        self.assertEqual((result.returncode, result.stdout), (137, b"ready\n"))
        isolated.verify_expiry(result)
        for status, output in [(0, b"ready\n"), (124, b"ready\n"), (137, b"")]:
            bad = subprocess.CompletedProcess(command, status, output)
            with self.assertRaises(SystemExit):
                isolated.verify_expiry(bad)


if __name__ == "__main__":
    unittest.main()
