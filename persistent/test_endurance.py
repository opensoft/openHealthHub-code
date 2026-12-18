"""PD5 and PD8. Fixtures exercise refusal boundaries only, never elapsed credit."""
import unittest
from unittest.mock import patch

from synthetic import module, fresh


def outcome():
    return dict(commits=1, receipts=1, reads=1, direct=1, backlog=0, refused=0,
                latency_ms=61000, peak_bytes=1234567, fenced=True, removed=True)


class Continuity(unittest.TestCase):
    def setUp(self):
        self.api = module(self, "endurance")
        self.clock = self.enterContext(patch.object(self.api, "elapsed", return_value=1000))
        self.day = self.api.Day()
        self.user = fresh()

    def open(self):
        self.day.open(0, self.user, attended=True)

    def test_no_credit_for_clipped_or_accelerated_day(self):
        self.open()
        self.day.record(0, outcome())
        with self.assertRaises(ValueError):
            self.day.finish()
        self.clock.return_value += 86_400_000
        with self.assertRaises(ValueError):
            self.day.finish()

    def test_duplicate_or_delayed_observation_invalidates_run(self):
        self.open()
        self.day.record(0, outcome())
        with self.assertRaises(ValueError):
            self.day.record(0, outcome())
        self.clock.return_value += 300000
        with self.assertRaises(ValueError):
            self.day.record(1, outcome())

    def test_absent_or_revoked_attendance_fences(self):
        self.open()
        self.clock.return_value += 10001
        with self.assertRaises(ValueError):
            self.day.record(0, outcome())
        self.assertTrue(self.day.fenced)

    def test_window_authority_is_distinct(self):
        self.open()
        self.clock.return_value += 28800000
        with self.assertRaises(ValueError):
            self.day.open(1, self.user, attended=True)

    def test_missed_sample_and_clock_rewind(self):
        for jump in (-1, 10001):
            day = self.api.Day()
            day.open(0, fresh(), attended=True)
            self.clock.return_value += jump
            with self.assertRaises(ValueError):
                day.pulse(True)
            self.assertTrue(day.fenced)

    def test_missing_effect_or_teardown(self):
        for key in ("commits", "receipts", "reads", "direct", "fenced", "removed"):
            day = self.api.Day()
            day.open(0, fresh(), attended=True)
            with self.assertRaises(ValueError):
                day.record(0, outcome() | {key: False if key in ("removed", "fenced") else 0})

    def test_redacted_bounds(self):
        for change in ({"secret": "private-marker"}, {"latency_ms": -1},
                       {"backlog": True}, {"commits": True}, {"refused": 2**63}):
            day = self.api.Day()
            day.open(0, fresh(), attended=True)
            with self.assertRaisesRegex(ValueError, "^qualification held$"):
                day.record(0, outcome() | change)

    def test_synthetic_window_is_never_human_attendance(self):
        self.day.open(0, fresh(), attended=False)
        for index in range(288):
            for sample in range(60):
                if index and index % 96 == 0 and sample == 0:
                    self.day.open(index//96, fresh(), attended=False)
                self.day.pulse(True)
                if sample == 5:
                    self.day.record(index, outcome())
                self.clock.return_value += 5000
        with self.assertRaises(ValueError):
            self.day.finish()

    def test_three_distinct_windows_and_exact_boundaries_fixture(self):
        for index in range(288):
            if index % 96 == 0:
                self.day.open(index//96, fresh(), attended=index < 96)
            for sample in range(60):
                self.day.pulse(True)
                if sample == 5:
                    self.day.record(index, outcome())
                self.clock.return_value += 5000
        result = self.day.finish()
        self.assertEqual(result["intervals"], 288)
        self.assertEqual(result["attended"], 1)
        self.assertEqual(result["max_latency_ms"], 61000)
        self.assertTrue(self.day.fenced)


class Retention(unittest.TestCase):
    def setUp(self):
        self.api = module(self, "retention")

    def test_copy_and_restore_inherit_birth(self):
        controls = self.api.Copies()
        controls.create("ledger", 100)
        controls.copy("ledger", "backup", 200)
        controls.copy("backup", "restore", 300)
        self.assertEqual(controls.deadline("restore"), 86400100)
        with self.assertRaises(ValueError):
            controls.copy("restore", "replacement", 86400100)

    def test_failed_disposal_and_unresolved_work_never_settle(self):
        for removed, pending in ((False, 0), (True, 1)):
            inventory = self.api.Copies()
            inventory.create("ledger", 100)
            with self.assertRaises(ValueError):
                inventory.close(900, pending, lambda _: removed)
            self.assertTrue(inventory.failed)

    def test_export_limit_and_rollback(self):
        inv = self.api.Copies()
        inv.create("export", 100)
        self.assertEqual(inv.deadline("export"), 2592000100)
        with self.assertRaises(ValueError):
            inv.close(99, 0, lambda _: True)

    def test_synthetic_policy_never_confers_site_authority(self):
        policies = self.api.synthetic_policies()
        self.assertEqual(len(policies), 8)
        self.assertFalse(self.api.gaps(policies, 10, synthetic=True))
        self.assertEqual(set(self.api.gaps(policies, 10)), set(policies))
        for key in ("purpose", "owner", "clock", "storage", "policy", "version",
                    "deletion", "verification", "exception", "scope", "expires"):
            incomplete = self.api.synthetic_policies()
            incomplete["facts"].pop(key)
            self.assertIn("facts", self.api.gaps(incomplete, 10, synthetic=True))

    def test_fact_storage_and_expired_or_mixed_policy(self):
        policies = self.api.synthetic_policies()
        policies["facts"]["storage"] = "hub"
        policies["trust"]["expires"] = 1
        policies["audit"]["scope"] = "site"
        self.assertEqual(set(self.api.gaps(policies, 10, synthetic=True)), {"facts","trust","audit"})
