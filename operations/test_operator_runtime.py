"""Proof checks for the operator, independent receiver, effect and stop boundaries."""
from pathlib import Path
import sys
import unittest

from samples import KEY, module, reading


class Operations(unittest.TestCase):
    def test_dependency_status_uses_real_current_evidence(self):
        view = module(self, "monitor")
        for name in ("alive", "authority", "storage"):
            row = view.snapshot(True, False, 0, {k: k != name for k in ("alive", "authority", "storage")})
            self.assertFalse(row[name])
            self.assertEqual(row["route"], "idle")
        for mode, published, paused in (("disabled", False, False), ("paused", True, True),
                                         ("active", True, False)):
            row = view.snapshot(published, paused, 1, {"alive": True, "authority": True, "storage": True})
            self.assertEqual(row["route"], mode)
            self.assertEqual(row["authorized"], int(mode == "active"))

    def test_receiver_has_independent_deadlines(self):
        reader = module(self, "receiver")
        api = module(self, "telemetry")
        packets = [api.sign(KEY, 0, reading()), None, None, api.sign(KEY, 3, reading())]
        class Clock:
            now = 0
            def read(self):
                return self.now
            def wait(self, due):
                self.now = due
                return packets.pop(0)
        clock = Clock()
        rows = []
        reader.sample(KEY, clock, rows.append, 4)
        self.assertEqual(clock.now, 20000)
        self.assertFalse(rows[1]["stale"])
        self.assertTrue(rows[2]["stale"])
        self.assertEqual(rows[2]["opened"], ["observation"])
        self.assertIsNone(rows[2]["queued"])
        self.assertFalse(rows[3]["stale"])

    def test_broker_refuses_wrong_role_order_and_unverified_symptom(self):
        host = module(self, "broker")
        for cause in ("receipt", "service", "authority", "storage"):
            order = host.Order(cause)
            for early in ("resume", "bypass", "clinical", "exchange", "pause", "watch"):
                with self.assertRaises(ValueError):
                    order.accept(early)
            order.accept("configure")
            with self.assertRaises(ValueError):
                order.accept("configure")
            with self.assertRaises(ValueError):
                order.finish(cause)

    def test_disclosure_and_incorrect_counts_stop_before_readiness(self):
        host = module(self, "broker")
        observed = {"accepted": 1, "receipts": 1, "billing": 0, "batches": 0, "outbound": 0}
        host.native(observed, 1)
        for name in observed:
            with self.assertRaises(ValueError):
                host.native(observed | {name: 4}, 1)
        with self.assertRaises(ValueError):
            host.native(observed | {"accepted": True}, 1)

    def test_only_fixed_operational_probes(self):
        source = Path(__file__).with_name("monitor.py")
        self.assertTrue(source.is_file())
        implementation = source.read_text()
        for value in ("INSERT ", "UPDATE ", "DELETE ", "pg_ctl", "subprocess.Popen", ".ok("):
            self.assertNotIn(value, implementation)

    def test_live_qualification_entry_rejects_unverified_inputs(self):
        sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"distribution"))
        host = module(self, "rehearsal14")
        with self.assertRaises(ValueError):
            host.rehearse({}, None)
        self.assertEqual(set(host.CAUSES), {"receipt", "storage", "authority", "service"})


    def test_native_accepted_queue_has_exact_pending_count(self):
        host = module(self, "broker")
        pending = {"accepted": 0, "receipts": 0, "billing": 0, "batches": 0, "outbound": 1}
        host.native(pending, 0, pending=1)
        with self.assertRaises(ValueError):
            host.native(pending, 0)
        with self.assertRaises(ValueError):
            host.native(pending | {"outbound": 2}, 0, pending=1)
