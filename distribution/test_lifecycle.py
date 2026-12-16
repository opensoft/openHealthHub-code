"""Authentication and ownership regression checks for offline lifecycle operations."""
from pathlib import Path
import secrets
import tempfile
import unittest
from unittest.mock import patch

import install
import seal
import service


class Ownership(unittest.TestCase):
    def setUp(self):
        self.assertTrue(hasattr(install, "Ownership"), "missing authenticated ownership record")
        self.key = secrets.token_bytes(32)
        self.owner = install.Ownership(self.key)
        self.inventory = {"home": 100113, "release": 100114}

    def test_private_marker(self):
        raw = self.owner.encode("staged", self.inventory)
        self.assertEqual(self.owner.decode(raw), ("staged", self.inventory))
        self.assertNotIn(self.key.hex().encode(), raw)
        self.assertNotIn(self.key, raw)

    def test_tamper(self):
        raw = self.owner.encode("staged", self.inventory)
        for changed in (raw + b" ", raw[:-1], raw.replace(b"staged", b"installed"),
                        raw.replace(b"100114", b"100115"), b"", b"{}", b"null",
                        raw.replace(b'"tag":', b'"tag":1,"tag":')):
            with self.assertRaisesRegex(seal.Refusal, "ownership"):
                self.owner.decode(changed)

    def test_wrong_ownership(self):
        other = install.Ownership(secrets.token_bytes(32))
        raw = self.owner.encode("installed", self.inventory)
        with self.assertRaisesRegex(seal.Refusal, "ownership"):
            other.decode(raw)

    def test_only_known_stages(self):
        for stage in ("", "running", "disabled", "unknown", "active"):
            with self.assertRaisesRegex(seal.Refusal, "ownership"):
                self.owner.encode(stage, self.inventory)

    def test_wrong_resource(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            with patch.object(install, "HOME", root/"exchange"):
                install.HOME.mkdir(mode=0o700)
                (install.HOME/"release").mkdir(mode=0o700)
                current = self.owner.resources("staged")
                self.assertIn("home", current)
                self.assertIn("release", current)
                (install.HOME/"release").rename(root/"saved")
                (install.HOME/"release").mkdir(mode=0o700)
                self.assertNotEqual(current, self.owner.resources("staged"))
                (install.HOME/"release").rmdir()
                (install.HOME/"release").symlink_to(root/"saved")
                with self.assertRaises(seal.Refusal):
                    self.owner.resources("staged")

    def test_one_writer(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(service, "ROOT", Path(folder)):
            with install.exclusive(), self.assertRaisesRegex(seal.Refusal, "busy"):
                with install.exclusive():
                    self.fail("accepted a parallel writer")
