"""Independent verification of recovery watchdog and scoped removal."""
import json
from pathlib import Path
import subprocess as sp
import sys
import time
import unittest
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parent))
from qualify import delivery, launcher, upload


class Orphan(unittest.TestCase):
    def test_abandonment(self):
        name = "ohh-011-abandon-" + uuid4().hex
        started = time.monotonic()
        try:
            observed = sp.run([*launcher.HUB, "--name", name, "-i", self.image,
                               "timeout", "-s", "KILL", "19", "python3", "-IBu",
                               "-c", launcher.BOOT, "orphan.py"],
                              input=json.dumps(upload(("probe.py", "orphan.py"))).encode()+b"\n",
                              stdout=sp.PIPE, stderr=sp.PIPE, timeout=55)
        finally:
            launcher.removed(name)
        self.assertEqual(observed.returncode, 137)
        self.assertTrue(19 <= time.monotonic()-started < 50)
        self.assertEqual(observed.stdout == b'{"abandoned": true}\n', True)
        self.assertFalse(observed.stderr)
        self.assertFalse(launcher.listed(name))


if __name__ == "__main__":
    Orphan.image = delivery.build("recovery")
    delivery.preflight(Orphan.image)
    unittest.main()
