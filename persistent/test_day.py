"""T010 readiness tests. Fixtures exercise only refusal and sequencing."""
from contextlib import ExitStack
from pathlib import Path
import json
import runpy
import socket
import time
import unittest
from unittest.mock import Mock, patch


class DayControl(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.runner = runpy.run_path(str(Path(__file__).with_name("qualify.py")))

    def module(self):
        self.assertIn("full_day", self.runner)
        from persistent import qualification
        return qualification

    def fixture(self):
        q = self.module()
        from persistent.synthetic import Signer, fresh
        keys, holders = [], []
        stack = self.enterContext(ExitStack())
        for i in range(3):
            roles = {r: Signer(stack) for r in q.roles(i == 1)}
            keys.append({r: key.public for r, key in roles.items()})
            holders.append(roles)
        return q, fresh(), keys, holders

    def test_day_has_no_rehearsal_fallback_or_shorter_mode(self):
        q = self.module()
        self.assertEqual((q.DAY, q.SLOT, q.WINDOW, q.PERIOD), (86400000, 300000, 28800000, 5000))
        with self.assertRaises(ValueError):
            q.plan("a"*64, 1000, 1, [])
        with self.assertRaises(ValueError):
            q.full_day(None, Mock(), None)
        self.assertFalse(hasattr(q, "Signer"))

    def test_three_independent_roles_and_witness_are_mandatory(self):
        q, scope, keys, _ = self.fixture()
        self.assertIn("presence", keys[1])
        self.assertNotIn("presence", keys[0])
        for role in keys[1]:
            other = [k.copy() for k in keys]
            del other[1][role]
            with self.assertRaises(ValueError):
                q.plan(scope, 1000, 1, other)
        for role in ("source", "destination", "operator", "approver", "observer", "backup", "stop"):
            other = [k.copy() for k in keys]
            other[2][role] = other[0][role]
            with self.assertRaises(ValueError):
                q.plan(scope, 1000, 1, other)
        with self.assertRaises(ValueError):
            q.plan(scope, 1000, True, keys)
        plan = q.plan(scope, 1000, 1, keys)
        self.assertEqual(plan.end(1), 1000+2*q.WINDOW)
        self.assertEqual(plan.end(2), 1000+q.DAY)

    def test_external_receipts_bound_to_scope_role_nonce_and_human_presence(self):
        q, scope, keys, holders = self.fixture()
        packet = dict(operation="pulse", slot=1, tick=5760, start=5000)
        check = q.Challenge(q.plan(scope, 5000, 1, keys), packet)
        proofs = {r: holder.sign(check.message(r)) for r, holder in holders[1].items()}
        for bad in (proofs | {"presence": proofs["operator"]},
                    {k: v for k, v in proofs.items() if k != "presence"},
                    proofs | {"source": b"x"*64}):
            self.assertRaises(ValueError, check.verify, bad)
        self.assertTrue(check.verify(proofs))
        self.assertRaises(ValueError, check.verify, proofs)
        fresh = q.Challenge(q.plan(scope, 5000, 1, keys), packet)
        self.assertRaises(ValueError, fresh.verify, proofs)

    def test_utc_and_boot_cannot_jump_or_lose_a_sample(self):
        q = self.module()
        for wall, boot, tick in ((10000, 1000, 1), (20000, 6000, 1), (15000, 11000, 1),
                                 (14999, 999, 1), (10000, 1000, 0)):
            clock = q.Cadence(10000, 1000)
            clock.check(0, 10000, 1000)
            with self.assertRaises(ValueError):
                clock.check(tick, wall, boot)
            with self.assertRaises(ValueError):
                clock.check(1, 15000, 6000)

    def test_endpoint_requires_independent_private_channels(self):
        q, _, keys, _ = self.fixture()
        a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        with self.assertRaises(ValueError):
            q.Channels(keys[0], dict.fromkeys(keys[0], a))
        with self.assertRaises(ValueError):
            q.Channels(keys[0], {})
        with self.assertRaises(ValueError):
            q.Channels(keys[0], {k: object() for k in keys[0]})

    def test_end_of_shift_requires_completed_work_and_signed_close(self):
        q = self.module()
        for i in (1, 2, 3):
            for counts in ((96*i-1, 5760*i), (96*i, 5760*i-1)):
                with self.assertRaises(ValueError):
                    q.turnover(i, *counts, True, True)
            for flags in ((False, True), (True, False), (1, True)):
                with self.assertRaises(ValueError):
                    q.turnover(i, 96*i, 5760*i, *flags)
            self.assertTrue(q.turnover(i, 96*i, 5760*i, True, True))

    def test_live_grant_enforced_before_effect_and_across_turnover(self):
        q = self.module()
        gate = q.Lease()
        with patch.object(q, "elapsed", return_value=1000):
            self.assertFalse(gate.live())
            gate.renew(1000, 6000, 7000)
            self.assertTrue(gate.live())
            self.assertEqual(gate.until, 7000)
        with patch.object(q, "elapsed", return_value=6000):
            self.assertFalse(gate.live())
            gate.renew(6000, 11000, 7000)
            self.assertTrue(gate.live())
        with patch.object(q, "elapsed", return_value=7000):
            self.assertFalse(gate.live())
            gate.close()
            with self.assertRaises(ValueError):
                gate.renew(7000, 12000, 17000)

    def test_member_withholds_receipt_then_no_later_grant_may_restart(self):
        q, scope, keys, _ = self.fixture()
        link, stop = Mock(), Mock()
        link.exchange.side_effect = TimeoutError
        guard = q.Controller(q.plan(scope, 100000, 1, keys), link, stop)
        with patch.object(q, "utc_ms", return_value=100000):
            with self.assertRaises(ValueError):
                guard.pulse()
            self.assertFalse(guard.lease.live())
            self.assertTrue(guard.failed)
            stop.trip.assert_called_once()
            with self.assertRaises(ValueError):
                guard.pulse()
        self.assertEqual(link.exchange.call_count, 1)

    def test_capacity_is_application_measurement_and_does_not_use_memory_events(self):
        q = self.module()
        load = q.Load()
        with self.assertRaises(ValueError):
            load.report()
        load.admit(100)
        with self.assertRaises(ValueError):
            load.admit(110)
        load.commit(250)
        load.fenced(5, [1])
        row = load.report()
        self.assertEqual(row["service_ms"], 150)
        self.assertEqual(row["peak_backlog"], 1)
        self.assertEqual(row["peak_decisions"], 5)
        self.assertEqual(row["refused"], 1)
        self.assertEqual(row["commits"], 1)
        self.assertEqual(row["decision_limit"], 64)
        self.assertEqual(row["peak_commits_per_second"], 1)

    def test_premature_destruction_or_extra_unobserved_container_is_fatal(self):
        q = self.module()
        control = q.Inventory()
        group = "ohh-015-"+"c"*32
        writer = "ohh-015-writer-"+"d"*32
        names = [group+"-approval", writer]
        names.extend(f"{group}-{n}-{r}" for n in range(3) for r in ("chart", "practice"))
        control.start(group, writer, 5000)
        for missing in ([], names[:-1], names+["foreign"]):
            with self.assertRaises(ValueError):
                control.check(missing, 7000, True, True)
        for args in ((names, 5000+q.DAY+1, True, True), (names, 7000, False, True),
                     (names, 7000, True, False)):
            with self.assertRaises(ValueError):
                control.check(*args)
        self.assertTrue(control.check(names, 7000, True, True))

    def test_loss_of_supervisor_or_late_heartbeat_trips_once(self):
        q = self.module()
        for event in (None, 12001, 999):
            stop = Mock()
            watcher = q.Watchdog(1000, stop)
            watcher.beat(1000, 6000)
            with self.assertRaises(ValueError):
                watcher.poll(event)
            stop.assert_called_once()
            with self.assertRaises(ValueError):
                watcher.beat(12000, 16000)
            stop.assert_called_once()


if __name__ == "__main__":
    unittest.main()
