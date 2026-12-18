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

    def test_unarmed_day_cannot_run_or_substitute_a_fixture(self):
        self.assertIn("qualify_day", self.runner)
        with self.assertRaises(ValueError):
            self.runner["qualify_day"](None, None, None)
        with self.assertRaises(ValueError):
            self.runner["qualify_day"](None, Mock(), self.runner["Rehearsal"])

    def test_separate_guardian_fences_on_lost_controller(self):
        self.assertIn("Guardian", self.runner)
        cls = self.runner["Guardian"]
        with cls() as child:
            self.assertNotEqual(child.process.pid, __import__("os").getpid())
            self.assertTrue(child.quiet())
            child.channel.close()
            self.assertNotEqual(child.process.wait(timeout=8), 0)
            with self.assertRaises(ValueError):
                child.beat(500)

    def test_guardian_never_stops_unregistered_or_mismatched_target(self):
        self.assertIn("Guardian", self.runner)
        from persistent.guardian import subject
        tag = "ohh-015-writer-"+"f"*32
        image = "sha256:"+"e"*64
        row = dict(Id="d"*64, Name="/"+tag, Image=image, Config={"Labels":{"ohh.007":tag}},
                   HostConfig={"AutoRemove":True, "NetworkMode":"none", "ReadonlyRootfs":True})
        self.assertEqual(subject(tag, image, row), row["Id"])
        for change in ({"Image":"different"}, {"Id":""}, {"Name":"/unrelated"},
                       {"Config":{"Labels":{}}}, {"HostConfig":{"NetworkMode":"bridge"}}):
            with self.assertRaises(ValueError):
                subject(tag, image, row | change)

    def test_each_grant_requires_fresh_scope_and_preapproved_public_roster(self):
        q, scope, keys, _ = self.fixture()
        self.assertTrue(hasattr(q, "Roster"))
        with self.assertRaises(ValueError):
            q.Roster(q.plan(scope, 5000, 1, keys), [])
        self.assertIn("installation_scope", self.runner)
        build = self.runner["installation_scope"]
        args = ["a"*40, "b"*40, "c"*40, b"installed", "d"*64]
        expected = build(*args)
        for index, value in enumerate(["e"*40, "f"*40, "1"*40, b"changed", "2"*64]):
            altered = args.copy()
            altered[index] = value
            self.assertNotEqual(build(*altered), expected)

    def test_live_meter_uses_peer_acks_actual_decision_cost_and_authority(self):
        cls = self.runner["Measurement"]
        self.assertTrue(hasattr(cls, "before") and hasattr(cls, "after"))
        live = Mock(return_value=True)
        watch = cls(list("abcdef"), 0, live)
        command = {"operation":"decide", "payload":json.dumps({"command":{"op":"admit"}})}
        with patch("persistent.measurement.elapsed", side_effect=[100, 240]):
            watch.before(command)
            watch.after({"operation":"finish"}, True)
        watch.after({"operation":"fenced","budget":{"count":6,"prior_counts":[1]}}, True)
        self.assertEqual(watch.load.report()["service_ms"], 140)
        self.assertEqual(watch.load.report()["peak_decisions"], 6)
        live.return_value = False
        with self.assertRaises(ValueError):
            watch.before({"operation":"commit"})

    def test_no_sender_can_claim_a_longer_window(self):
        peer = object.__new__(self.runner["Peers"])
        peer.test, peer.completed = "test_native_commit_and_fresh_review", None
        peer.window_end, peer.workers = 10000, []
        peer.used = set()
        peer.current = lambda: True
        peer.signer = Mock()
        from persistent.exchange import canonical
        self.assertTrue(hasattr(peer, "limit"))
        with patch("persistent.peer_case.now", return_value=5000):
            payload = canonical(dict(command=dict(op="start",worker="fresh",until=20000),
                                     generation=0, challenge="challenge",expires=6000))
            with self.assertRaises(ValueError):
                peer.decide(payload.decode())
        self.assertFalse(peer.workers)
        peer.signer.sign.assert_not_called()

    def test_measurements_cannot_cross_into_the_next_five_minute_slot(self):
        q = self.module()
        self.assertTrue(hasattr(q, "record_before"))
        guard = Mock()
        guard.day.intervals = 0
        with patch.object(q, "elapsed", return_value=301000):
            with self.assertRaises(ValueError):
                q.record_before(guard, 301000, ({}, {}))
        guard.measure.assert_not_called()

    def test_each_process_requires_real_distinct_role_pipes_and_positive_closure(self):
        q, scope, keys, holders = self.fixture()
        self.assertTrue(hasattr(q, "Roster"))
        streams, response = [], []
        for window in keys:
            clients, servers = {}, {}
            for role in window:
                a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
                self.addCleanup(a.close)
                self.addCleanup(b.close)
                clients[role], servers[role] = a,b
            streams.append(clients)
            response.append(servers)
        schedule = q.plan(scope, 5000, 1, keys)
        duplicate = [s.copy() for s in streams]
        duplicate[2]["source"] = streams[0]["source"]
        with self.assertRaises(ValueError):
            q.Roster(schedule, duplicate)
        roster = q.Roster(schedule, streams)
        check = q.Challenge(schedule, dict(slot=0, operation="open", tick=0))
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(roster.exchange, check, q.elapsed()+3500)
            for role, server in response[0].items():
                server.settimeout(2)
                server.send(holders[0][role].sign(server.recv(8192)))
            self.assertTrue(check.verify(future.result(timeout=4)))
        roster.retire(0)
        with self.assertRaises(ValueError):
            roster.exchange(check, q.elapsed()+1000)

    def test_stale_or_unproven_turnover_and_late_admission_are_held(self):
        q = self.module()
        self.assertTrue(hasattr(q, "Transition"))
        with self.assertRaises(ValueError):
            q.Transition().finish()
        with self.assertRaises(ValueError):
            q.Transition().observe(None)
        from persistent.synthetic import Signer
        stack = self.enterContext(ExitStack())
        signer = Signer(stack)
        check = q.Transition()
        check.observe(signer)
        with self.assertRaises(ValueError):
            check.finish()
        stack.close()
        self.assertTrue(check.finish())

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


    def test_approval_and_running_population_must_be_seen_before_removal_credit(self):
        from persistent.guardian import Targets
        child = Targets()
        with patch.object(child, "present", return_value=[]):
            child.arm("ohh-015-"+"a"*32, "ohh-015-writer-"+"b"*32, "writer", "site")
            with self.assertRaises(ValueError):
                child.confirm()
        self.assertTrue(hasattr(child, "observe"))

    def test_participant_cannot_be_moved_silently_to_another_roster(self):
        q, scope, keys, _ = self.fixture()
        from persistent.synthetic import Signer
        stack = self.enterContext(ExitStack())
        first = q.plan(scope, 5000, 1, keys)
        keys[2]["operator"] = Signer(stack).public
        second = q.plan(scope, 5000, 1, keys)
        with patch.object(q.secrets, "token_hex", return_value="a"*64):
            msg = lambda p: q.Challenge(p, dict(slot=0, operation="open")).message("source")
            self.assertNotEqual(msg(first), msg(second))

    def test_rehearsal_keys_cannot_sign_day_challenges_or_attendance(self):
        self.assertIn("check_day", self.runner)
        from persistent import drill
        q, scope, keys, _ = self.fixture()
        schedule = q.plan(scope, 5000, 1, keys)
        request = dict(slot=0, operation="open", tick=0, interval=0, row=None)
        day = q.Challenge(schedule, request)
        probe = drill.Probe(schedule, request)
        self.assertRaises(ValueError, drill.permit, "operator", day.message("operator"), scope)
        self.assertRaises(ValueError, drill.permit, "presence", probe.message("operator"), scope)
        self.assertRaises(ValueError, drill.permit, "operator", probe.message("operator"), "f"*64)
        self.assertTrue(drill.permit("operator", probe.message("operator"), scope))
        self.assertRaises(ValueError, drill.Probe, schedule, request | {"slot":1})
        self.assertRaises(ValueError, drill.Probe, schedule, request | {"tick":120})

    def test_rehearsal_cannot_finish_as_a_day(self):
        self.assertIn("check_day", self.runner)
        from persistent import drill
        q, scope, keys, _ = self.fixture()
        check = drill.Drill(q.plan(scope, 5000, 1, keys), Mock(), Mock())
        with self.assertRaises(ValueError):
            check.finish()
        self.assertFalse(check.finished)

    def test_record_stays_inside_the_proven_interval_when_receipt_is_due(self):
        q = self.module()
        self.assertTrue(hasattr(q, "record_due"))
        guard = Mock()
        guard.day.origin = 1000
        guard.day.intervals = 0
        with patch.object(q, "elapsed", return_value=5999):
            self.assertFalse(q.record_due(guard, 6000, ("row", "load")))
            guard.measure.assert_not_called()
        with patch.object(q, "elapsed", return_value=6500):
            self.assertTrue(q.record_due(guard, 11000, ("row", "load")))
            guard.measure.assert_called_once()
        with patch.object(q, "elapsed", return_value=300999):
            self.assertRaises(ValueError, q.record_due, guard, 301000, ("row", "load"))

    def test_real_day_refuses_a_schedule_with_separate_clocks_at_start(self):
        q, scope, keys, _ = self.fixture()
        control = Mock()
        with patch.object(q, "utc_ms", return_value=12000):
            guard = q.Controller(q.plan(scope, 10000, 1, keys), control, Mock())
            self.assertRaises(ValueError, guard.pulse)
        control.exchange.assert_not_called()

    def test_witnessed_counts_are_required_even_if_removal_is_reported(self):
        q = self.module()
        self.assertTrue(hasattr(q, "status"))
        self.assertEqual(q.status(0,0,False), dict(readiness="paused", backlog=0, window=0))
        self.assertEqual(q.status(1,1,True), dict(readiness="measuring", backlog=1, window=1))
        self.assertRaises(ValueError, q.status, 3,0,False)
        self.assertRaises(ValueError, q.status, 0,2,True)


if __name__ == "__main__":
    unittest.main()
