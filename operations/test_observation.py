"""Health, time, independence and private scope."""
import unittest
from unittest.mock import Mock

from samples import KEY, module, reading


class Observation(unittest.TestCase):
    def setUp(self):
        self.api = module(self, "telemetry")
        self.receiver = self.api.Receiver(KEY, 0)

    def test_separate_states(self):
        for i, mode in enumerate(("disabled", "paused", "idle", "active")):
            sample = reading(route=mode)
            view = self.receiver.poll(i*5000, self.api.sign(KEY, i, sample))
            self.assertEqual(view["route"], mode)
            self.assertTrue(view["alive"] and view["ready"])
            self.assertEqual(view["age"], 0)

    def test_process_is_not_readiness(self):
        for field in ("authority", "storage", "alive"):
            state = reading(**{field: False})
            report = self.api.Receiver(KEY, 0).poll(0, self.api.sign(KEY, 0, state))
            self.assertIs(report["alive"], field != "alive")
            self.assertFalse(report["ready"])
            self.assertFalse(report[field])

    def test_reject_replay_and_foreign(self):
        for event in (self.api.sign(bytes(reversed(KEY)), 1, reading(authorized=61)),
                      self.api.sign(KEY, 0, reading(authorized=40)),
                      self.api.sign(KEY, 2, reading(authorized=40))):
            other = self.api.Receiver(KEY, 0)
            other.poll(0, self.api.sign(KEY, 0, reading()))
            self.assertEqual(other.poll(5000, event)["age"], 5)
            self.assertIsNone(other.poll(10000, None)["authorized"])

    def test_loss_and_return(self):
        packet = self.api.sign(KEY, 0, reading(held=2))
        first = self.receiver.poll(0, packet)
        self.assertEqual(first["held"], 2)
        self.assertEqual(self.receiver.poll(4999, None)["age"], 4)
        one = self.receiver.poll(5000, None)
        self.assertEqual(one["age"], 5)
        self.assertFalse(one["stale"])
        report = self.receiver.poll(10000, None)
        self.assertTrue(report["stale"])
        self.assertIsNone(report["ready"])
        self.assertIsNone(report["held"])
        self.assertIsNone(report["route"])
        self.assertIsNone(report["alive"])
        self.assertEqual(report["age"], 10)
        fresh = self.receiver.poll(15000, self.api.sign(KEY, 3, reading()))
        self.assertEqual(fresh["age"], 0)
        self.assertFalse(fresh["stale"])

    def test_never_observed(self):
        self.assertIsNone(self.receiver.poll(0, None)["ready"])
        self.assertIsNone(self.receiver.poll(5000, None)["held"])
        self.assertTrue(self.receiver.poll(10000, None)["stale"])

    def test_jump_and_forgery(self):
        event = self.api.sign(KEY, 0, reading())
        view = self.receiver.poll(0, event)
        view["authorized"] = 42
        self.assertEqual(self.receiver.poll(1, None)["authorized"], 0)
        self.assertTrue(self.receiver.poll(31000, event)["stale"])
        with self.assertRaises(ValueError):
            self.receiver.poll(30000, None)

    def test_no_operator_capabilities(self):
        for verb in ("pause", "retry", "resume", "release", "grant", "revoke", "send"):
            self.assertFalse(hasattr(self.receiver, verb))

    def test_pause_does_not_depend_on_observer(self):
        route = Mock()
        route.call.return_value = {"result": "ok", "path": "paused"}
        self.api.pause(route)
        route.call.assert_called_once_with("operator", "pause")
        route.call.return_value = {"result": "denied", "path": "paused"}
        with self.assertRaises(ValueError):
            self.api.pause(route)

    def test_deadlines_and_recovery_identity(self):
        for key in (bytes(32), KEY[:-1], None):
            with self.assertRaises(ValueError):
                self.api.Receiver(key, 0)
        for value in (-1, True, None, 0.1):
            with self.assertRaises(ValueError):
                self.receiver.poll(value, None)
        self.receiver.poll(0, self.api.sign(KEY, 0, reading()))
        second = self.api.sign(KEY, 1, reading(held=4))
        self.assertEqual(self.receiver.poll(4999, second)["held"], 0)
        self.assertEqual(self.receiver.poll(5000, second)["held"], 4)
        self.assertEqual(self.receiver.poll(5000, self.api.sign(KEY, 1, reading()))["held"], 4)
