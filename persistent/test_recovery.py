"""PD6/PD7. No observer can operate the service or confer a route grant."""
import secrets
import unittest
from unittest.mock import patch

from synthetic import fresh, module


def status(**changes):
    return {"alive": True, "authority": True, "storage": True, "route": "active",
                "authorized": 1, "queued": 1, "held": 0, "uncertain": 0, "rejected": 0,
                "expired": 0, "disposal": "verified", "progress": 0} | changes


class Monitoring(unittest.TestCase):
    def setUp(self):
        self.api = module(self, "recovery")
        self.clock = self.enterContext(patch.object(self.api, "elapsed", return_value=1000))
        self.key = secrets.token_bytes(32)
        self.alerts = []
        from contextlib import ExitStack
        from synthetic import Signer
        stack = self.enterContext(ExitStack())
        self.first, self.second = Signer(stack), Signer(stack)
        self.pipe = self.api.Monitor(self.key, self.alerts.append,
                                     self.first.public, self.second.public)
        self.n = 0

    def tick(self, data):
        self.clock.return_value = 1000 + self.n * 5000
        frame = self.api.telemetry.sign(self.key, self.n, data) if data is not None else None
        self.n += 1
        return self.pipe.sample(frame)

    def test_stale_unknown_and_two_healthy(self):
        self.tick(status())
        self.tick(None)
        view = self.tick(None)
        self.assertIsNone(view["queued"])
        self.assertIn("observation", view["opened"])
        self.assertIn("observation", self.tick(status())["incidents"])
        self.assertIn("observation", self.tick(status())["cleared"])
        self.assertFalse(hasattr(self.pipe, "resume"))

    def test_alert_dedup_and_escalation(self):
        self.tick(status(storage=False, disposal="failed", uncertain=1))
        self.assertEqual(len(self.alerts), 3)
        for alert in self.alerts[:]:
            self.assertEqual(alert["to"], "primary")
            self.assertIn(alert["cause"], ("storage", "cleanup", "receipt"))
        self.tick(status(storage=False, disposal="failed", uncertain=1))
        self.assertEqual(len(self.alerts), 6)
        self.assertEqual([a["to"] for a in self.alerts[3:]], ["backup"]*3)
        self.tick(status(storage=False, disposal="failed", uncertain=1))
        self.assertEqual(len(self.alerts), 6)

    def test_no_stall_credit_for_pause(self):
        for _ in range(8):
            self.assertNotIn("stall", self.tick(status(route="paused"))["incidents"])
        for _ in range(6):
            self.assertNotIn("stall", self.tick(status())["incidents"])
        self.assertIn("stall", self.tick(status())["opened"])
        incident = self.alerts[-1]
        self.assertFalse(self.pipe.acknowledge(incident, "backup"))
        proof = self.first.sign(self.pipe.receipt(incident))
        self.assertTrue(self.pipe.acknowledge(incident, proof))
        self.assertFalse(self.pipe.acknowledge(incident, proof))
        self.tick(status(progress=1))
        self.assertIn("stall", self.tick(status(progress=1))["cleared"])
        self.assertEqual(len(self.alerts), 1)

    def test_unconfirmed_pause_demands_external_fence(self):
        calls = []
        def pause():
            raise TimeoutError()
        def fence():
            calls.append("fence")
        with self.assertRaises(ValueError):
            self.api.stop(pause, fence, lambda: False)
        self.assertEqual(calls, ["fence"])
        self.assertEqual(self.api.stop(pause, fence, lambda: True), "fenced")
        self.assertEqual(self.api.stop(lambda: True, fence, lambda: True), "paused")


class Recovery(unittest.TestCase):
    def setUp(self):
        self.api = module(self, "recovery")
        self.clock = self.enterContext(patch.object(self.api, "elapsed", return_value=5000))
        self.start = {name: fresh() for name in self.api.HISTORIES}
        self.start.update(generation=2, pending=0)
        self.safe = {"verified": True, "authority": True, "readable": True, "paused": True,
                         "prior_fenced": True, "exclusive": True}

    def drill(self):
        return self.api.Drill(self.start)

    def test_comparison_includes_receipts_witness_and_all_histories(self):
        for key in ("source", "practice", "receipts", "spent", "revocations",
                    "checkpoint", "witness", "generation", "ledger", "pending"):
            drill = self.drill()
            changed = self.start | {key: fresh()}
            with self.assertRaises(ValueError):
                drill.verify(changed, self.safe)
            with self.assertRaises(ValueError):
                drill.verify(self.start, self.safe)

    def test_incomplete_recovery_never_passes(self):
        for key in self.safe:
            drill = self.drill()
            with self.assertRaises(ValueError):
                drill.verify(self.start, self.safe | {key: False})

    def test_expired_or_rewound_recovery_clock(self):
        for delta in (3600001, -1):
            drill = self.drill()
            self.clock.return_value += delta
            with self.assertRaises(ValueError):
                drill.verify(self.start, self.safe)

    def test_usable_pause_does_not_approve_return(self):
        drill = self.drill()
        self.clock.return_value += 3600000
        self.assertEqual(drill.verify(self.start, self.safe), 3600000)
        for change in ({"approved": False}, {"exclusive": False}, {"pending": 1},
                       {"compatible": False}, {"path": "0.14.0"}, {"path": "automatic"},
                       {"checkpoint": fresh()}):
            with self.assertRaises(ValueError):
                drill.handback(**({"approved": True, "exclusive": True, "compatible": True,
                                       "checkpoint": self.start["checkpoint"],
                                       "pending": 0, "path": "direct"} | change))
        self.assertFalse(drill.resumed)
