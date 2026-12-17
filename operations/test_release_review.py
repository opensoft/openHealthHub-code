"""Guard private staging and actual clock advancement on every release."""
import ast
import os
from pathlib import Path
import stat
from types import SimpleNamespace
import unittest

import intake


class ReviewCorrections(unittest.TestCase):
    def test_clock_test_has_no_deferred_mock_lambda(self):
        source = Path(__file__).with_name("test_live_clock.py")
        tree = ast.parse(source.read_bytes())
        self.assertFalse(any(isinstance(node, ast.Lambda) for node in ast.walk(tree)))
        self.assertIn("return_value", source.read_text())

    def test_public_or_unverified_runtime_is_refused(self):
        self.assertTrue(hasattr(intake, "checked_runtime"))
        uid = os.getuid()
        home = Path("/run/user")/str(uid)
        def verify(owner, mode, filesystem, resolved):
            info = SimpleNamespace(st_uid=owner, st_mode=stat.S_IFDIR | mode)
            mounts = f"20 10 0:1 / {home} rw,nosuid,nodev - {filesystem} tmpfs rw"
            return intake.checked_runtime(info, mounts, resolved)
        self.assertEqual(verify(uid, 0o700, "tmpfs", home), home)
        for args in ((uid, 0o777, "tmpfs", home), (uid, 0o770, "tmpfs", home),
                     (uid+1, 0o700, "tmpfs", home), (uid, 0o700, "ext4", home),
                     (uid, 0o700, "tmpfs", Path("/other"))):
            with self.assertRaises(ValueError):
                verify(*args)

    def test_public_signature_verification_leaves_no_staging_files(self):
        import inspect
        implementation = inspect.getsource(intake.signature)
        self.assertNotIn("private_stage(", implementation)
        self.assertIn("pass_fds", implementation)

    def test_declared_runtime_and_guide(self):
        guide = Path(__file__).with_name("operator.md").read_text()
        self.assertIn("/run/user", guide)
        self.assertIn("tmpfs", guide)
        self.assertIn("0700", guide)


    def test_prerequisite_available_before_the_signed_archive_is_open(self):
        guide = Path(__file__).resolve().parents[1]/"README.md"
        text = guide.read_text().split('python3 -IB intake.py')[0]
        for term in ("0700", "tmpfs", "/run/user", "findmnt", "stat -c"):
            with self.subTest(precondition=term):
                self.assertIn(term, text)
