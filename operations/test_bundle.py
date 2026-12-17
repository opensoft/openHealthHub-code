"""Offline operation bundle. Exercise real signatures, deterministic inventory and isolation."""
from hashlib import sha256
from pathlib import Path
import sys
import unittest

from samples import module

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/"distribution"))
import signing
import seal


class Bundle(unittest.TestCase):
    def setUp(self):
        self.api = module(self, "intake")
        self.pack = module(self, "bundle")
        self.files = {name: name.encode() for name in self.api.MEMBERS}
        self.source = "34"*20
        self.data = self.pack.encode(self.source, self.files)
        self.proof = signing.sign(sha256(self.data).hexdigest())
        self.approval = self.api.authorize(self.proof)

    def test_exact_inventory(self):
        header, files = self.api.opened(self.data, self.proof, self.approval)
        self.assertEqual(files, self.files)
        self.assertEqual(header["source"], self.source)
        self.assertEqual(header["digests"], {k: seal.digest_of(v) for k, v in files.items()})
        self.assertEqual(self.data, self.pack.encode(self.source, dict(reversed(list(files.items())))))
        self.assertTrue({"code/operations/operator.md", "code/operations/procedures.py",
                         "code/upgrades/console13.py", "base.tar", "delta.tar",
                         "code/distribution/seal.py", "code/operations/broker.py",
                         "code/operations/receiver.py", "spec/contracts/upstreams.lock.json"} <= files.keys())

    def test_substituted_or_unapproved_signer(self):
        second = signing.sign(self.proof["digest"])
        with self.assertRaises(ValueError):
            self.api.opened(self.data, second, self.approval)
        for field in self.proof:
            fake = self.proof | {field: "00"*(len(self.proof[field])//2)}
            with self.assertRaises(ValueError):
                self.api.opened(self.data, fake, self.approval)

    def test_even_a_signed_unexpected_member_stops(self):
        for name in ("../outside", "secret.key", "code/operations/foreign.py"):
            files = self.files | {name: b"raw"}
            data = seal.archive(files)
            proof = signing.sign(seal.digest_of(data))
            approval = self.api.authorize(proof)
            with self.assertRaises(ValueError):
                self.api.opened(data, proof, approval)

    def test_guide_drift_and_missing_contents(self):
        short = self.files.copy()
        short.pop("base.tar")
        with self.assertRaises(ValueError):
            self.pack.encode(self.source, short)
        other = self.files | {"code/operations/operator.md": b"changed"}
        data = self.pack.encode(self.source, other)
        with self.assertRaises(ValueError):
            self.api.opened(data, self.proof, self.approval)
        with self.assertRaises(ValueError):
            self.pack.encode("0"*40, self.files)

    def test_clean_directory_interface(self):
        self.assertTrue(hasattr(self.api, "launch"))
        self.assertTrue(hasattr(self.pack, "build"))
        for name in ("receiver.py", "operator_process.py", "broker.py", "rehearsal14.py", "monitor.py"):
            self.assertTrue((ROOT/"operations"/name).is_file(), name)
        self.assertNotIn(b"check_output", (ROOT/"operations/operator_process.py").read_bytes())
