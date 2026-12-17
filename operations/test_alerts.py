"""Boundaries use the receiver's own elapsed time, never service time."""
import json
import unittest

from samples import KEY, module, reading


class Alerts(unittest.TestCase):
    def setUp(self):
        self.api = module(self, "telemetry")
        self.host = self.api.Receiver(KEY, 0)
        self.assertIn("incidents", self.host.poll(0, self.api.sign(KEY, 0, reading())))

    def step(self, second, **values):
        return self.host.poll(second*1000, self.api.sign(KEY, second//5, reading(**values)))

    def test_immediate_independent_causes(self):
        fault = {"storage": False, "authority": False, "uncertain": 1, "disposal": "failed"}
        causes = {"storage", "authority", "receipt", "cleanup"}
        self.assertEqual(set(self.step(5, **fault)["opened"]), causes)
        duplicate = self.step(10, **fault)
        self.assertEqual(set(duplicate["incidents"]), causes)
        self.assertFalse(duplicate["opened"])
        self.assertFalse(self.step(15)["cleared"])
        self.assertEqual(set(self.step(20)["cleared"]), causes-{"cleanup"})
        self.assertEqual(self.step(25, disposal="verified")["incidents"], ["cleanup"])
        self.assertEqual(self.step(30, disposal="verified")["cleared"], ["cleanup"])

    def test_recurrence_and_incomplete_verification(self):
        self.assertEqual(self.step(5, alive=False)["opened"], ["service"])
        self.step(10)
        self.assertFalse(self.step(15, alive=False)["opened"])
        self.step(20)
        self.host.poll(25000, None)
        self.assertIn("service", self.step(30)["incidents"])
        self.assertEqual(self.step(35)["cleared"], ["service"])
        self.assertEqual(self.step(40, alive=False)["opened"], ["service"])

    def test_missing_and_resumption(self):
        self.assertFalse(self.host.poll(5000, None)["incidents"])
        self.assertEqual(self.host.poll(10000, None)["opened"], ["observation"])
        self.assertFalse(self.host.poll(15000, None)["opened"])
        self.assertEqual(self.step(20)["incidents"], ["observation"])
        self.assertEqual(self.step(25)["cleared"], ["observation"])

    def test_skipped_deadlines_are_not_healthy(self):
        self.step(5, uncertain=1)
        self.step(10)
        self.assertEqual(set(self.step(25)["incidents"]), {"observation", "receipt"})
        self.assertEqual(set(self.step(30)["cleared"]), {"observation", "receipt"})

    def test_uncertain_receipt_cannot_clear_during_outage(self):
        self.step(5, uncertain=1)
        self.step(10, storage=False)
        self.step(15, storage=False)
        self.assertIn("receipt", self.step(20)["incidents"])
        self.assertEqual(set(self.step(25)["cleared"]), {"storage", "receipt"})

    def test_stall_on_boundary_ignores_rejections(self):
        for second in range(5, 35, 5):
            state = self.step(second, route="active", queued=1, authorized=1, rejected=second)
            self.assertFalse(state["incidents"])
        self.assertFalse(self.host.poll(34999, None)["incidents"])
        self.assertEqual(self.step(35, route="active", queued=1, authorized=1)["opened"], ["stall"])
        self.assertFalse(self.step(40, route="active", queued=1, authorized=1)["opened"])
        self.assertFalse(self.step(45, progress=1)["cleared"])
        self.assertEqual(self.step(50, progress=1)["cleared"], ["stall"])

    def test_no_false_stall(self):
        for route in ("paused", "disabled", "idle"):
            port = self.api.Receiver(KEY, 0)
            for slot in range(9):
                view = port.poll(slot*5000, self.api.sign(KEY, slot, reading(route=route, held=1)))
                self.assertFalse(view["incidents"])

    def test_progress_pause_missing_and_readiness_reset_stall(self):
        work = {"route": "active", "authorized": 1, "queued": 1}
        for start, gap in enumerate(({"progress": 1}, {"route": "paused"}, None,
                                     {"storage": False}, {"authority": False}), 1):
            for second in range(start*45, start*45+45, 5):
                if second == start*45+20 and gap is None:
                    self.host.poll(second*1000, None)
                    continue
                change = gap if second == start*45+20 else {}
                row = self.step(second, **(work | change))
                self.assertNotIn("stall", row["incidents"])
            self.host = self.api.Receiver(KEY, start*45000+45000)

    def test_expired_and_rejected_counters(self):
        for name in ("authorized", "queued", "held", "uncertain", "expired", "rejected"):
            sample = reading(**{name: 3})
            self.assertEqual(self.api.validate(sample)[name], 3)
            for value in (-1, 65, True, float("inf"), "sensitive"):
                with self.subTest(name=name), self.assertRaises(ValueError):
                    self.api.validate(sample | {name: value})

    def test_malformed_private_values_never_echo(self):
        private = "foreign-token-sensitive-clinical-marker"
        for i, field in enumerate(("user", "route", "disposal", "alive", "progress", "rejected"), 1):
            candidate = reading(**{field: private})
            with self.assertRaises(ValueError) as caught:
                self.api.validate(candidate)
            self.assertNotIn(private, str(caught.exception))
            view = self.host.poll(5000*i, b"?"*32+private.encode())
            self.assertNotIn(private, json.dumps(view))
            self.assertNotIn("progress", view)
        self.assertTrue(view["stale"])

    def test_unchanged_slot_never_repeats_an_event(self):
        self.assertEqual(self.step(5, authority=False)["opened"], ["authority"])
        self.assertFalse(self.host.poll(5001, None)["opened"])
        self.assertIn("authority", self.host.poll(5001, None)["incidents"])

    def test_verified_progress_recovers_with_another_item_still_queued(self):
        for slot in range(1, 8):
            view = self.step(slot*5, route="active", queued=2, authorized=2)
        self.assertIn("stall", view["incidents"])
        for slot in (8, 9):
            view = self.step(slot*5, route="active", queued=1, authorized=1, progress=1)
            self.assertEqual(view["cleared"], ["stall"] if slot == 9 else [])

    def test_missing_sample_cannot_clear_a_stall_for_the_same_work(self):
        for slot in range(1, 8):
            self.step(slot*5, route="active", queued=1, authorized=1)
        self.host.poll(40000, None)
        for slot in (9, 10):
            view = self.step(slot*5, route="active", queued=1, authorized=1)
            self.assertIn("stall", view["incidents"])
