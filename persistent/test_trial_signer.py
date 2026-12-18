"""Isolated target only. Exercise the synthetic trial signer against the pinned CLI."""
from contextlib import ExitStack
import importlib.util
from pathlib import Path
import subprocess
import time
import unittest
from unittest.mock import patch

import synthetic


class TrialSigning(unittest.TestCase):
    def factory(self):
        self.assertIsNotNone(importlib.util.find_spec("trial_signer"))
        from trial_signer import TrialSigner
        return TrialSigner

    def test_no_process_per_signature(self):
        # Measure representative role and roster signatures, never a receipt.
        with ExitStack() as stack:
            signer = getattr(synthetic, "trial_key", synthetic.Signer)(stack)
            with patch.object(subprocess, "Popen", wraps=subprocess.Popen) as calls:
                values = [signer.sign(b"synthetic"+bytes([i])+bytes(3000)) for i in range(16)]
            self.assertEqual(len(set(values)), 16)
            self.assertEqual(calls.call_count, 0)

    def test_warm_signing_time(self):
        with ExitStack() as stack:
            signer = getattr(synthetic, "trial_key", synthetic.Signer)(stack)
            begin = time.clock_gettime_ns(time.CLOCK_MONOTONIC_RAW)
            proofs = [signer.sign(b"synthetic"+i.to_bytes(4, "little")+b"0"*3000)
                      for i in range(200)]
            duration = (time.clock_gettime_ns(time.CLOCK_MONOTONIC_RAW)-begin)//1000000
            self.assertLess(duration, 500)
            self.assertEqual(len(set(proofs)), 200)

    def test_cross_check_independent_cli(self):
        from distribution import seal
        with ExitStack() as stack:
            actor = self.factory()(stack)
            foreign = self.factory()(stack)
            self.assertNotEqual(actor.public, foreign.public)
            message = b"synthetic\0one"
            proof = actor.sign(message)
            self.assertEqual(len(proof), 64)
            self.assertTrue(seal.authentic(actor.public, proof, message))
            self.assertFalse(seal.authentic(foreign.public, proof, message))
            self.assertFalse(seal.authentic(actor.public, proof, b"synthetic\0two"))
            self.assertFalse(seal.authentic(actor.public, proof[:-1]+bytes([proof[-1]^1]), message))

    def test_signing_stops_on_disposal(self):
        with ExitStack() as stack:
            actor = self.factory()(stack)
            self.assertEqual(len(actor.public), 44)
            with self.assertRaises(ValueError):
                actor.sign("string")
        with self.assertRaises(ValueError):
            actor.sign(b"denied")
        actor.close()

    def test_unverified_library_never_loaded(self):
        factory = self.factory()
        with ExitStack() as stack, patch.object(Path, "read_bytes", return_value=b"other"), \
                patch("ctypes.CDLL") as loader:
            with self.assertRaises(ValueError):
                factory(stack)
            loader.assert_not_called()

    def test_fixture_scope(self):
        self.assertTrue(hasattr(synthetic, "trial_key"))
        with ExitStack() as stack:
            case = type("Case", (), {"enterContext":stack.enter_context})()
            # Ordinary writer and cold-restore fixtures keep their original signer.
            self.assertTrue(all(type(k) is synthetic.Signer for k in synthetic.keys(case).values()))
            keys = synthetic.keys(case, trial=True)
            self.assertTrue(all(type(k) is self.factory() for k in keys.values()))
            self.assertEqual(len(keys), len({k.public for k in keys.values()}))
        with self.assertRaises(ValueError):
            keys["worker"].sign(b"retired")
