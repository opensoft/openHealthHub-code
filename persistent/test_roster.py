"""Exercise fresh target roster verification independently of writer signatures."""
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

from synthetic import Rig, keys, module, fresh


class Verification(unittest.TestCase):
    def setUp(self):
        self.c = module(self,"custody")
        self.keys = keys(self,trial=True)
        self.rig = Rig(self, self.keys, fresh(), live=True)

    def test_no_child_process_per_roster(self):
        with patch.object(subprocess,"Popen",wraps=subprocess.Popen) as calls:
            for _ in range(4):
                self.rig.authority.stop_identity()
        self.assertEqual(calls.call_count,0)

    def test_roster_still_checks_both_readers_every_time(self):
        self.assertTrue(getattr(self.rig.authority,"_native_rosters",False))
        readers = self.rig.authority._readers
        seen = [[],[]]
        def watch(i, read):
            def observe(challenge):
                seen[i].append(challenge)
                return read(challenge)
            return observe
        self.rig.authority._readers = tuple((watch(i,r),k) for i,(r,k) in enumerate(readers))
        for _ in range(3):
            self.rig.authority.stop_identity()
        self.assertEqual(len(set(seen[0])),3)
        self.assertEqual(seen[0],seen[1])
        self.rig.vault.roster["fence"]["revoked"] = True
        with self.assertRaises(ValueError):
            self.rig.authority.stop_identity()

    def test_cli_interoperability_replay_and_wrong_roots(self):
        self.assertTrue(hasattr(self.c,"verify_roster"))
        reader = self.rig.vault
        challenge = fresh()
        data,signature = reader(challenge)
        key = self.keys["vault"].public
        raw = self.c.ROSTER+data
        self.c.signed(key,signature,raw)
        self.c.verify_roster(key,signature,raw)
        scope = fresh()
        with self.assertRaises(ValueError):
            self.c.attested(lambda _: (data,signature),key,scope,native=True)
        for k,s,m in ((self.keys["issuer"].public,signature,raw),
                      (key,signature[:-1],raw),(key[1:],signature,raw),
                      (key,bytes(64),raw),(key,signature,raw+b"\x00")):
            with self.assertRaises(ValueError):
                self.c.verify_roster(k,s,m)

    def test_mismatched_provider_fails_closed(self):
        self.assertTrue(hasattr(self.c,"roster_library"))
        self.c.roster_library.cache_clear()
        with patch.object(Path,"read_bytes",return_value=b"untrusted"), patch("ctypes.CDLL") as lib:
            with self.assertRaises(ValueError):
                self.rig.authority.stop_identity()
            lib.assert_not_called()

    def test_ordinary_reader_and_action_proofs_keep_cli(self):
        self.assertTrue(getattr(self.rig.authority,"_native_rosters",False))
        ordinary = Rig(self,keys(self),fresh())
        self.assertFalse(ordinary.authority._native_rosters)
        with patch.object(self.c.seal,"authentic",wraps=self.c.seal.authentic) as verifier:
            ordinary.authority.stop_identity()
            self.assertEqual(verifier.call_count,2)
            self.rig.authority.require("deliver",fresh(),self.keys["worker"].sign,actors={})
            self.assertEqual(verifier.call_count,3)
