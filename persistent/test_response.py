"""Automated PD5 operator responses. No start, recovery or route authority."""
from contextlib import ExitStack
from pathlib import Path
import secrets
import sys
import time
import unittest
from unittest.mock import patch

sys.path[:0] = [str(Path(__file__).resolve().parents[1]), str(Path(__file__).resolve().parent)]
from persistent import recovery
from synthetic import Signer
from test_recovery import status


class Responses(unittest.TestCase):
    def setUp(self):
        self.clock = self.enterContext(patch.object(recovery, "elapsed", return_value=100))
        stack = self.enterContext(ExitStack())
        self.first, self.backup = Signer(stack), Signer(stack)
        self.key = secrets.token_bytes(32)
        self.alerts = []
        self.reset()

    def reset(self):
        self.alerts.clear()
        self.monitor = recovery.Monitor(self.key, self.alerts.append,
                                        self.first.public, self.backup.public)

    def tick(self, index, healthy=False):
        self.clock.return_value = self.monitor.start+5000*index
        row = status(storage=healthy, queued=0)
        return self.monitor.sample(recovery.telemetry.sign(self.key, index, row))

    def test_expiry_even_when_poll_is_delayed(self):
        self.tick(0)
        primary, = self.alerts
        proof = self.first.sign(self.monitor.receipt(primary))
        self.clock.return_value += 5000
        self.assertFalse(self.monitor.acknowledge(primary, proof))
        self.tick(1)
        self.assertEqual([n["to"] for n in self.alerts], ["primary", "backup"])

    def test_proof_crossing_deadline_is_stale(self):
        self.tick(0)
        alert, = self.alerts
        proof = self.first.sign(self.monitor.receipt(alert))
        self.clock.side_effect = [self.monitor.start+4999, self.monitor.start+5000]
        self.assertFalse(self.monitor.acknowledge(alert, proof))

    def test_backup_failure_survives_two_healthy_observations(self):
        self.tick(0)
        self.tick(1)
        backup = self.alerts[-1]
        self.assertFalse(self.monitor.acknowledge(backup, bytes(64)))
        self.tick(2, True)
        self.assertIn("storage", self.tick(3, True)["cleared"])
        self.assertTrue(getattr(self.monitor, "escalation_failed", False))
        self.assertFalse(self.monitor.acknowledge(backup, self.backup.sign(self.monitor.receipt(backup))))
        self.assertEqual(len(self.alerts), 2)
        self.assertFalse(hasattr(self.monitor, "resume"))

    def test_automated_responsive_and_unavailable_cases(self):
        self.assertTrue(hasattr(self.monitor, "escalation_failed"))
        self.offsets = []
        with patch.object(recovery, "elapsed", self.real_clock):
            for responsive in (True, False, None):
                self.reset()
                delivery = []
                def delivered(notice):
                    delivery.append(self.real_clock() - self.monitor.start)
                    self.alerts.append(notice)
                self.monitor.emit = delivered
                primary_ms = backup_ms = None
                for index in range(4):
                    due = self.monitor.start+5000*index
                    while self.real_clock() < due:
                        time.sleep(max(0, (due-self.real_clock())/1000))
                    self.assertLess(self.real_clock(), due+5000)
                    packet = recovery.telemetry.sign(self.key, index, status(storage=index >= 2, queued=0))
                    if index == 0:
                        incident = self.real_clock() - self.monitor.start
                    view = self.monitor.sample(packet)
                    if index == 0:
                        self.assertIn("storage", view["opened"])
                        primary, = self.alerts
                        raw = self.monitor.receipt(primary)
                        self.assertFalse(self.monitor.acknowledge(primary, self.backup.sign(raw)))
                        self.assertFalse(self.monitor.acknowledge(primary, bytes(64)))
                        proof = self.first.sign(raw)
                        if responsive:
                            self.assertTrue(self.monitor.acknowledge(primary, proof))
                            primary_ms = self.real_clock() - self.monitor.start
                            self.assertFalse(self.monitor.acknowledge(primary, proof))
                    if index == 1 and not responsive:
                        self.assertFalse(self.monitor.acknowledge(primary, proof))
                        secondary = self.alerts[-1]
                        self.assertEqual(secondary["to"], "backup")
                        if responsive is False:
                            receipt = self.backup.sign(self.monitor.receipt(secondary))
                            self.assertTrue(self.monitor.acknowledge(secondary, receipt))
                            backup_ms = self.real_clock() - self.monitor.start
                            self.assertFalse(self.monitor.acknowledge(secondary, receipt))
                    if index == 2:
                        self.assertIn("storage", view["incidents"])
                self.assertIn("storage", view["cleared"])
                self.offsets.append([incident, delivery[0], primary_ms,
                                     None if responsive else delivery[1], backup_ms,
                                     self.real_clock() - self.monitor.start])
                self.assertEqual(len(self.alerts), 1 if responsive else 2)
                self.assertIs(self.monitor.escalation_failed, responsive is None)
                self.assertFalse(hasattr(self.monitor, "resume"))

    real_clock = staticmethod(recovery.elapsed)


if __name__ == "__main__":
    unittest.main()
