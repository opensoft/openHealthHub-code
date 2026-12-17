"""Require the same custody rules at installation and independent verification."""
import os
from pathlib import Path
import tempfile
import unittest

from samples import module


class Custody(unittest.TestCase):
    def test_linked_or_insecure_evidence(self):
        api = module(self, "intake")
        self.assertTrue(hasattr(api, "private_bytes"))
        with tempfile.TemporaryDirectory() as home:
            data = Path(home)/"operations.tar"
            data.write_bytes(b"synthetic")
            data.chmod(0o600)
            self.assertEqual(api.private_bytes(data, 9), b"synthetic")
            with self.assertRaises(ValueError):
                api.private_bytes(data, 8)
            data.chmod(0o644)
            with self.assertRaises(ValueError):
                api.private_bytes(data, 9)
            data.chmod(0o600)
            other = Path(home)/"second"
            other.symlink_to(data)
            with self.assertRaises((ValueError, OSError)):
                api.private_bytes(other, 9)
            other.unlink()
            os.link(data, other)
            with self.assertRaises(ValueError):
                api.private_bytes(data, 9)

    def test_no_special_files_in_custody_check(self):
        api = module(self, "intake")
        self.assertTrue(hasattr(api, "private_bytes"))
        with tempfile.TemporaryDirectory() as home:
            data = Path(home)/"approval.json"
            os.mkfifo(data, 0o600)
            with self.assertRaises(ValueError):
                api.private_bytes(data, 2048)

    def test_evidence_verification_refuses_shared_file_before_parsing(self):
        from unittest.mock import patch
        api = module(self, "evidence14")
        with tempfile.TemporaryDirectory() as home:
            data = Path(home)/"approval.json"
            data.write_bytes(b"{}")
            data.chmod(0o644)
            folder = Path(home)
            with patch.object(Path, "read_bytes", side_effect=AssertionError("unbounded")):
                with self.assertRaises(ValueError):
                    api.candidate(folder, "a"*64)
