"""Independent inputs for private upgrade contract checks."""
from copy import deepcopy
import importlib
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
SOURCE = "ab" * 20
PRIOR = "2f0f6ec5669c0fd7fceace1d08de7a689c75f551ef32d69906d61f99eb9394de"
FINGERPRINT = "d10e437f0360f1ef94f6eed0da2d05ef77616977af1635b32145a4ae5d45b115"
OLD_MANIFEST = "7a8427cc5ab1cae63e5f101c7887bb0a24905788018f615443efb5af9f6fa3c8"
sys.path.insert(0, str(HERE.parent / "distribution"))
import seal


def module(test, name):
    test.assertIsNotNone(importlib.util.find_spec(name), "missing " + name)
    return importlib.import_module(name)


class Fixture:
    def archive(self):
        return self.release.encode(SOURCE, self.files)

    def plan(self):
        return self.p.plan(self.identity, self.facts, self.target, self.evidence, "88"*32, 500,
                           self.release.approval(self.proof))


class Pair(Fixture, unittest.TestCase):
    def setUp(self):
        self.release = module(self, "release_pair")
        self.files = {name: name.encode() for name in self.release.MEMBERS}
        self.files[seal.BINARY] = b"\x7fELF\x02\x01candidate"
        self.proof = {"digest": "14"*32, "signer": "302a300506032b6570032100"+"11"*32,
                      "signature": "27"*64}

class Plans(Pair):
    def setUp(self):
        super().setUp()
        self.p = module(self, "compatibility")
        self.identity = self.release.inspect(self.archive())[0]
        self.target = "33"*32
        self.facts = self.p.inventory(self.identity, self.target, 1, False)
        self.evidence = {"witness": "44"*32, "checkpoint": "55"*32, "cluster": "66"*32, "owner": "77"*32,
                         "expires": 239000, "decisions": 23, "revision": 23, "generation": 1,
                         "paused": True, "jobs": 4, "paths": ["compatible", "hold"]}
