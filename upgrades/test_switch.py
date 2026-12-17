"""Gate one upgrade with independently observed identities."""
from pathlib import Path
from tempfile import TemporaryDirectory
import os
import subprocess
import sys

from cases import Plans, module, seal, deepcopy, patch


class Switch(Plans):
    def setUp(self):
        super().setUp()
        self.control = module(self, "coordinator")
        self.move = module(self, "migration")
        self.bound = self.plan()

    def test_one_generation(self):
        with TemporaryDirectory() as work, patch.object(self.control.service, "ROOT", Path(work)):
            with self.control.exclusive():
                contender = "import os,fcntl,sys; fd=os.open(sys.argv[1],os.O_DIRECTORY);" \
                            "fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)"
                result = subprocess.run([sys.executable, "-IB", "-c", contender, work],
                                        capture_output=True, timeout=5, check=False)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(b"BlockingIOError", result.stderr)
            self.assertFalse(list(Path(work).iterdir()))

    def test_readiness_covers_every_endpoint(self):
        requested = self.bound["to"]
        self.control.readiness(self.bound, requested, 501)
        for key in requested:
            for change in (self.bound["from"][key], None):
                if change == requested[key]:
                    continue
                with self.subTest(key=key), self.assertRaises(seal.Refusal):
                    self.control.readiness(self.bound, requested | {key: change}, 501)
        with self.assertRaises(seal.Refusal):
            self.control.readiness(self.bound, requested, 239000)

    def test_no_partial_change(self):
        with TemporaryDirectory() as work:
            target = Path(work)/"recovery"
            target.write_bytes(b"prior")
            target.chmod(0o500)
            with self.assertRaises(seal.Refusal):
                self.move.switch(target, b"other", b"next")
            self.assertEqual(target.read_bytes(), b"prior")
            self.move.switch(target, b"prior", b"next")
            inode = target.stat().st_ino
            self.move.switch(target, b"prior", b"next")
            self.assertEqual(inode, target.stat().st_ino)
            self.assertEqual(target.read_bytes(), b"next")
            self.assertEqual(target.stat().st_mode & 0o777, 0o500)
            self.assertEqual(list(Path(work).iterdir()), [target])

    def test_block_unsafe_executable(self):
        with TemporaryDirectory() as work:
            target = Path(work)/"recovery"
            origin = Path(work)/"other"
            origin.write_bytes(b"prior")
            origin.chmod(0o500)
            target.symlink_to(origin)
            with self.assertRaises(seal.Refusal):
                self.move.switch(target, b"prior", b"next")
            self.assertEqual(origin.read_bytes(), b"prior")

    def test_no_legacy_ownership(self):
        key = os.urandom(32)
        owner = self.control.transfer_key(key, self.bound)
        self.assertNotEqual(owner, key)
        self.assertEqual(owner, self.control.transfer_key(key, deepcopy(self.bound)))
        for field in self.bound:
            self.assertNotEqual(owner, self.control.transfer_key(key, self.bound | {field: None}))

    def test_preserve_both_populations(self):
        required = {"jobs": 4, "held": 1, "consumed": 1, "receipts": 1, "revoked": True, "queued": 1,
                    "uncertain": 1, "attempts": [1, 1, 0, 0], "generation": 1, "decisions": 23,
                    "revision": 23, "expires": 239000, "migrated": False, "checkpoint": "55"*32}
        after = required | {"migrated": True}
        self.control.continuity(self.bound, required, after)
        for field in after:
            with self.subTest(key=field), self.assertRaises(seal.Refusal):
                self.control.continuity(self.bound, required, after | {field: None})
        for key in ("generation", "decisions", "revision", "expires", "jobs", "checkpoint"):
            bad = required | {key: 88}
            with self.subTest(key=key), self.assertRaises(seal.Refusal):
                self.control.continuity(self.bound, bad, bad | {"migrated": True})
