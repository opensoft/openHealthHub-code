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
        observer = Mock()
        with self.assertRaises(ValueError):
            q.full_day(None, observer, None)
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
        packet = {"operation": "pulse", "slot": 1, "tick": 5760, "start": 5000}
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
        shared = dict.fromkeys(keys[0], a)
        with self.assertRaises(ValueError):
            q.Channels(keys[0], shared)
        with self.assertRaises(ValueError):
            q.Channels(keys[0], {})
        invalid = {k: object() for k in keys[0]}
        with self.assertRaises(ValueError):
            q.Channels(keys[0], invalid)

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
        for op in ("admit", "lease", "vote"):
            load.accepted(op, 125)
        load.commit(250)
        for op in ("settle", "read", "release"):
            load.accepted(op, 255)
        load.fenced(6, [])
        row = load.report()
        self.assertEqual(row["service_ms"], 150)
        self.assertEqual(row["peak_backlog"], 1)
        self.assertEqual(row["peak_decisions"], 6)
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
        observer = Mock()
        with self.assertRaises(ValueError):
            self.runner["qualify_day"](None, observer, self.runner["Rehearsal"])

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
        row = {"Id": "d"*64, "Name": "/"+tag, "Image": image, "Config": {"Labels":{"ohh.007":tag}},
                   "HostConfig": {"AutoRemove":True, "NetworkMode":"none", "ReadonlyRootfs":True}}
        self.assertEqual(subject(tag, image, row), row["Id"])
        for change in ({"Image":"different"}, {"Id":""}, {"Name":"/unrelated"},
                       {"Config":{"Labels":{}}}, {"HostConfig":{"NetworkMode":"bridge"}}):
            with self.assertRaises(ValueError):
                subject(tag, image, row | change)

    def test_each_grant_requires_fresh_scope_and_preapproved_public_roster(self):
        q, scope, keys, _ = self.fixture()
        self.assertTrue(hasattr(q, "Roster"))
        schedule = q.plan(scope, 5000, 1, keys)
        with self.assertRaises(ValueError):
            q.Roster(schedule, [])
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
        with patch("persistent.measurement.elapsed", side_effect=[100,110,135,155,240,250,280,310]):
            watch.before(command)
            for op in ("admit", "lease", "vote"):
                watch.accepted(op)
            watch.after({"operation":"finish"}, True)
            for op in ("settle", "read", "release"):
                watch.accepted(op)
        watch.after({"operation":"fenced","budget":{"count":6,"prior_counts":[]}}, True)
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
            payload = canonical({"command": {"op": "start","worker": "fresh","until": 20000},
                                     "generation": 0, "challenge": "challenge","expires": 6000})
            decoded = payload.decode()
            with self.assertRaises(ValueError):
                peer.decide(decoded)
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
        check = q.Challenge(schedule, {"slot": 0, "operation": "open", "tick": 0})
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(roster.exchange, check, q.elapsed()+3500)
            for role, server in response[0].items():
                server.settimeout(2)
                server.send(holders[0][role].sign(server.recv(8192)))
            self.assertTrue(check.verify(future.result(timeout=4)))
        roster.retire(0)
        deadline = q.elapsed()+1000
        with self.assertRaises(ValueError):
            roster.exchange(check, deadline)

    def test_stale_or_unproven_turnover_and_late_admission_are_held(self):
        q = self.module()
        self.assertTrue(hasattr(q, "Transition"))
        transition = q.Transition()
        with self.assertRaises(ValueError):
            transition.finish()
        transition = q.Transition()
        with self.assertRaises(ValueError):
            transition.observe(None)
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
            msg = lambda p: q.Challenge(p, {"slot": 0, "operation": "open"}).message("source")
            self.assertNotEqual(msg(first), msg(second))

    def test_rehearsal_keys_cannot_sign_day_challenges_or_attendance(self):
        self.assertIn("check_day", self.runner)
        from persistent import drill
        q, scope, keys, _ = self.fixture()
        schedule = q.plan(scope, 5000, 1, keys)
        request = {"slot": 0, "operation": "open", "tick": 0, "interval": 0, "row": None}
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
        self.assertEqual(q.status(0,0,False), {"readiness": "paused", "backlog": 0, "window": 0})
        self.assertEqual(q.status(1,1,True), {"readiness": "measuring", "backlog": 1, "window": 1})
        self.assertRaises(ValueError, q.status, 3,0,False)
        self.assertRaises(ValueError, q.status, 0,2,True)


    def test_no_renewal_while_an_interval_is_overdue(self):
        q = self.module()
        from persistent import measurement
        guard = Mock()
        guard.day.origin = 0
        guard.day.intervals = 0
        pending = Mock()
        pending.result.side_effect = TimeoutError()
        pending.done.return_value = False
        with patch.object(q.time, "sleep"), patch.object(measurement, "collect", return_value=None):
            with self.assertRaises(ValueError):
                q.observe(lambda g: pending, guard, 61)
        self.assertEqual(guard.pulse.call_count, 60)

    def test_no_late_start_or_clock_slew_can_extend_the_window(self):
        q = self.module()
        self.assertTrue(hasattr(q.Lease, "bound"))
        lease = q.Lease()
        with patch.object(q, "elapsed", return_value=1000), patch.object(q, "utc_ms", return_value=10200):
            lease.bound(10000, 15000)
            lease.renew(1000, 6000, 6000)
            self.assertEqual(lease.until, 5800)
            self.assertTrue(lease.live())
        with patch.object(q, "elapsed", return_value=5750), patch.object(q, "utc_ms", return_value=15000):
            self.assertFalse(lease.live())
        with patch.object(q, "elapsed", return_value=5800), patch.object(q, "utc_ms", return_value=14999):
            self.assertFalse(lease.live())

    def test_commit_permit_cannot_outlive_a_lost_sample(self):
        p = object.__new__(self.runner["Peers"])
        p.test = "test_native_measured_set"
        p.sites = [None, "practice"]
        p.current = lambda: True
        p.voted = p.waiting = True
        p.permit_until, p.window_end = 9000, 30000
        p.observation = lambda: 5010
        sites = self.runner["sites"]
        with patch.object(sites.launcher, "send") as send, patch.object(sites, "receive", return_value="committed"):
            with patch("persistent.peer_case.now", return_value=5000):
                self.assertTrue(p.commit(8000))
                send.assert_called_once_with("practice", 5010)
            p.waiting = True
            with patch("persistent.peer_case.now", return_value=5010):
                with self.assertRaises(ValueError):
                    p.commit(8000)
                self.assertEqual(send.call_count, 1)

    def test_no_interruption_or_reopen_in_a_measured_workload(self):
        import ast
        self.assertIn("MEASURED", self.runner)
        case = self.runner["MEASURED"]
        self.assertNotIn(case, self.runner["NATIVE"])
        src = Path(__file__).with_name("native_case.py").read_text()
        fn, = [node for node in ast.walk(ast.parse(src)) if isinstance(node, ast.FunctionDef) and node.name == case]
        calls = {n.func.attr for n in ast.walk(fn) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)}
        self.assertFalse(calls & {"stop", "rotate", "restart", "recover"})
        self.assertLessEqual({"deliver", "review", "fenced"}, calls)
        self.runner["verify_completion"](case, case)

    def test_unsigned_decision_counts_cannot_replace_the_observed_sequence(self):
        q = self.module()
        self.assertTrue(hasattr(q.Load, "accepted"))
        load = q.Load()
        load.admit(10)
        for op in ("admit", "lease", "vote"):
            load.accepted(op, 20)
        load.commit(240)
        for op in ("settle", "read", "release"):
            load.accepted(op, 250)
        for count, history in ((1, [1]), (5, []), (6, [1]), (7, [])):
            with self.assertRaises(ValueError):
                load.fenced(count, history)
        load.fenced(6, [])
        self.assertEqual(load.report()["peak_decisions"], 6)

    def test_no_credit_before_writer_confirms_admission_and_settlement(self):
        q = self.module()
        load = q.Load()
        load.admit(1000)
        load.commit(1240)
        with self.assertRaises(ValueError):
            load.fenced(4, [2])

    def test_guard_refuses_preexisting_target_and_replacement(self):
        from persistent import guardian
        group, name = "ohh-015-"+"a"*32, "ohh-015-writer-"+"b"*32
        ids = ["d"*64]
        child = guardian.Targets()
        with patch.object(guardian, "engine", return_value=ids[0].encode()):
            with self.assertRaises(ValueError):
                child.arm(group, name, "build", "site")
        self.assertFalse(child.names)
        child.names = {name: "build"}
        child.seen = {name: "e"*64}
        calls = []
        def engine(*args, **opts):
            calls.append(args[0])
            return json.dumps([{"Id":ids[0], "Name":"/"+name, "State":{"Running":True}}]).encode()
        with patch.object(child, "present", side_effect=[ids, [], []]), patch.object(guardian, "engine", engine):
            with patch.object(guardian, "subject", return_value=ids[0]):
                with self.assertRaises(ValueError):
                    child.stop()
        self.assertNotIn("kill", calls)

    def test_guard_handles_blocked_inspection_without_losing_stop_authority(self):
        from persistent import guardian
        self.assertTrue(hasattr(guardian, "inspect_until"))
        import threading
        complete = threading.Event()
        left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        with left, right:
            right.close()
            start = time.monotonic()
            try:
                deadline = guardian.elapsed()+3500
                def wait_for_completion():
                    return complete.wait(3)
                with self.assertRaises(ValueError):
                    guardian.inspect_until(left, deadline, wait_for_completion)
                self.assertLess(time.monotonic()-start, 1)
            finally:
                complete.set()

    def test_guard_stops_remaining_targets_even_if_one_is_unreachable(self):
        from persistent import guardian
        child = guardian.Targets()
        ids = ["a"*64, "b"*64]
        name = "ohh-015-writer-"+"c"*32
        child.names = {name: "build", "ohh-015-"+"d"*32+"-approval": "site"}
        child.seen = {name: ids[1]}
        calls = []
        def engine(*args, **opts):
            if args[-1] == ids[0]:
                raise TimeoutError()
            if args[0] == "kill":
                calls.append(args[-1])
                return b""
            return json.dumps([{"Id":ids[1], "Name":"/"+name, "State":{"Running":True}}]).encode()
        with patch.object(child, "present", side_effect=[ids, [], []]), patch.object(guardian, "engine", engine):
            with patch.object(guardian, "subject", return_value=ids[1]):
                with self.assertRaises((TimeoutError, ValueError)):
                    child.stop()
        self.assertEqual(calls, [ids[1]])

    def test_stalled_eligible_work_trips_independently_of_healthy_signers(self):
        q = self.module()
        self.assertTrue(hasattr(q, "Progress"))
        clock = q.Progress()
        self.assertTrue(clock.check(50000))
        clock.change(51000, True)
        self.assertTrue(clock.check(80999))
        with self.assertRaises(ValueError):
            clock.check(81000)
        clock.change(81001, False)
        with self.assertRaises(ValueError):
            clock.check(81002)

    def test_no_start_without_non_authorizing_readiness_from_all_three_windows(self):
        q, scope, keys, _ = self.fixture()
        self.assertTrue(hasattr(q.Roster, "ready"))
        schedule = q.plan(scope, q.utc_ms()+30000, 1, keys)
        roster = object.__new__(q.Roster)
        roster.schedule = schedule
        roster.channels = [Mock() for _ in keys]
        roster.slot = 0
        roster.channels[0].exchange.return_value = {}
        with self.assertRaises(ValueError):
            roster.ready()
        req = json.loads(roster.channels[0].exchange.call_args.args[0].body)
        self.assertEqual(req["request"]["operation"], "readiness")
        self.assertEqual(roster.slot, 0)

    def test_probe_can_report_last_measurement_but_never_an_extra_pulse(self):
        from persistent import drill
        q, scope, keys, _ = self.fixture()
        schedule = q.plan(scope, 5000, 1, keys)
        packet = {"slot": 0, "operation": "measure", "tick": 120, "interval": 2, "row": {}}
        check = drill.Probe(schedule, packet)
        self.assertTrue(drill.permit("backup", check.message("backup"), scope))
        for op in ("open", "pulse"):
            self.assertRaises(ValueError, drill.Probe, schedule, packet | {"operation":op})

    def test_failed_enrollment_does_not_partially_take_over_any_channels(self):
        q, scope, keys, _ = self.fixture()
        links = []
        for window in keys:
            link = {}
            for role in window:
                a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
                self.addCleanup(a.close)
                self.addCleanup(b.close)
                link[role] = a
            links.append(link)
        links[2]["operator"] = links[0]["observer"].dup()
        self.addCleanup(links[2]["operator"].close)
        self.assertRaises(ValueError, q.Roster, q.plan(scope, 5000, 1, keys), links)
        self.assertTrue(all(s.getblocking() for entry in links for s in entry.values()))

    def test_all_windows_close_only_after_witnessed_handoff(self):
        q, scope, keys, holders = self.fixture()
        schedule = q.plan(scope, 10000, 1, keys)
        events = []
        def sign(challenge, deadline):
            body = json.loads(challenge.body)
            slot = body["request"]["slot"]
            events.append((slot, body["request"]["operation"]))
            return {r: signer.sign(challenge.message(r)) for r, signer in holders[slot].items()}
        link, stop = Mock(), Mock()
        stop.quiet.return_value = stop.close.return_value = True
        link.exchange.side_effect = sign
        from persistent import endurance
        wall, boot = 10000, 1000
        def wall_time():
            return wall

        def boot_time():
            return boot

        with patch.object(q, "utc_ms", wall_time), patch.object(q, "elapsed", boot_time), \
             patch.object(endurance, "elapsed", boot_time):
            gate = q.Controller(schedule, link, stop)
            for i in range(3):
                gate.pulse()
                old = gate.lease
                gate.day.intervals = 96*(i+1)
                gate.cadence.index = gate.day.pulses = 5760*(i+1)
                wall += q.WINDOW
                boot += q.WINDOW
                self.assertFalse(old.live())
            result = gate.finish()
            self.assertEqual(events, [(s, op) for s in range(3) for op in ("open","pulse","close")])
            self.assertIn("observed_closures", result)
            self.assertEqual(result["observed_closures"], [schedule.end(i) for i in range(3)])

    def test_role_rejection_during_readiness_prevents_any_open(self):
        q, scope, keys, holders = self.fixture()
        schedule = q.plan(scope, q.utc_ms()+30000, 1, keys)
        self.assertTrue(hasattr(q.Roster, "ready"))
        roster = object.__new__(q.Roster)
        roster.schedule, roster.slot, roster.channels = schedule, 0, []
        events = []
        def reply(challenge, deadline):
            packet = json.loads(challenge.body)["request"]
            events.append(packet["operation"])
            slot = packet["slot"]
            return {k: signer.sign(challenge.message(k)) for k, signer in holders[slot].items()}
        for _ in keys:
            channel = Mock()
            channel.exchange.side_effect = reply
            roster.channels.append(channel)
        self.assertTrue(roster.ready())
        self.assertEqual(events, ["readiness"]*3)
        self.assertEqual(roster.slot, 0)
        roster.channels[2].exchange.side_effect = lambda *_: {}
        self.assertRaises(ValueError, roster.ready)
        self.assertNotIn("open", events)

    def test_stall_escalates_out_of_band_after_fencing(self):
        q, scope, keys, _ = self.fixture()
        actions = []
        class Link:
            def incident(self, slot, cause):
                actions.append((slot, cause))
        stop = Mock()
        stop.trip.side_effect = lambda: actions.append("trip")
        guard = q.Controller(q.plan(scope, q.utc_ms(), 1, keys), Link(), stop)
        self.assertTrue(hasattr(guard, "progress"))
        guard.progress.change(q.elapsed()-30001, True)
        guard.day.pulses = 1
        guard.cadence.index = 1
        guard.day.origin -= q.PERIOD
        guard.cadence.origin -= q.PERIOD
        guard.cadence.start -= q.PERIOD
        guard.opened = 1
        with self.assertRaises(ValueError):
            guard.pulse()
        self.assertEqual(actions, ["trip", (0,"stall")])
        with self.assertRaises(ValueError):
            guard.pulse()
        self.assertEqual(len(actions), 2)

    def test_unacknowledged_stall_calls_backup_with_separate_proof(self):
        q, scope, keys, holders = self.fixture()
        self.assertTrue(hasattr(q.Roster, "incident"))
        roster = object.__new__(q.Roster)
        roster.schedule = q.plan(scope, q.utc_ms(), 1, keys)
        roster.slot = 0
        channel = Mock()
        roster.channels = [channel]
        calls = []
        def ack(role, message, deadline):
            calls.append(role)
            return b"" if role == "operator" else holders[0][role].sign(message)
        channel.notify.side_effect = ack
        self.assertEqual(roster.incident(0, "stall"), "backup")
        self.assertEqual(calls, ["operator", "backup"])
        channel.notify.side_effect = TimeoutError
        with self.assertRaises(ValueError):
            roster.incident(0, "stall")

    def test_real_capacity_gate_denies_before_forward_and_preserves_counters(self):
        q = self.module()
        self.assertTrue(hasattr(q.Load, "reserve"))
        load = q.Load()
        self.assertTrue(load.reserve(1000))
        self.assertFalse(load.reserve(1010))
        self.assertEqual(load.refused, 1)
        self.assertEqual(load.start, 1000)
        self.assertEqual(load.decisions, 0)

    def test_hold_before_notification_and_fresh_read_until_sample_has_headroom(self):
        q = self.module()
        cls = self.runner["Measurement"]
        for op in ("notification", "begin"):
            lease = q.Lease()
            guard = Mock(lease=lease)
            watch = cls(list("abcdef"), 0, lease.live, guard)
            current = [5950]
            def next_tick(delay):
                current[0] = 6100
                lease.renew(6000, 11000, 30000)
            with patch.object(q, "elapsed", side_effect=lambda: current[0]), patch.object(q.time, "sleep", next_tick), \
                 patch.object(q, "boot", side_effect=lambda: current[0]+25000):
                lease.renew(1000, 6000, 30000)
                self.assertTrue(watch.before({"operation":op}))
                self.assertEqual(current[0], 6100)
                self.assertEqual(lease.until, 30000)

    def test_loss_during_headroom_wait_cannot_start_a_new_event(self):
        q = self.module()
        lease = q.Lease()
        cls = self.runner["Measurement"]
        watch = cls(list("abcdef"),0,lease.live,Mock(lease=lease))
        def close_during_wait(_):
            lease.close()

        with patch.object(q, "elapsed", return_value=5950), patch.object(q.time, "sleep", close_during_wait), \
             patch.object(q, "boot", return_value=30950):
            lease.renew(1000,6000,6000)
            self.assertTrue(lease.live())
            with self.assertRaises(ValueError):
                watch.before({"operation":"notification"})
        self.assertIsNone(watch.load.start)

    def test_unexpired_receipt_waits_for_a_fresh_observation_after_verification(self):
        p = object.__new__(self.runner["Peers"])
        self.assertTrue(hasattr(p, "observed"))
        p.observation = Mock(side_effect=[5000, 10000])
        p.meter = Mock()
        p.meter.live.return_value = True
        with patch("persistent.peer_case.now", return_value=5010):
            self.assertEqual(p.observed(5300), 5300)
            p.meter.live.assert_called_once()
            with self.assertRaises(ValueError):
                p.observed(5000)

    def test_elapsed_credit_uses_raw_observation_and_never_accelerated_sender_time(self):
        q = self.module()
        values = {time.CLOCK_BOOTTIME: 201000, time.CLOCK_MONOTONIC_RAW: 198500}
        with patch.object(time, "clock_gettime_ns", lambda clock: values[clock]*1000000):
            self.assertEqual(q.elapsed(),198500)
            self.assertTrue(hasattr(q,"ObservedDay"))
            day = q.ObservedDay()
            self.assertEqual(day.origin,198500)
            values[time.CLOCK_BOOTTIME] += 5001
            values[time.CLOCK_MONOTONIC_RAW] += 4920
            self.assertEqual(day.tick(),4920)
            self.assertEqual(day.pulses,0)

    def test_boottime_deadlines_are_capped_without_transferring_clock_epochs(self):
        q = self.module()
        self.assertTrue(hasattr(q, "boot_limit"))
        with patch.object(q, "elapsed", return_value=50000), patch.object(q, "boot", return_value=9654321):
            self.assertEqual(q.boot_limit(49999), 0)
            self.assertEqual(q.boot_limit(50000), 0)
            self.assertEqual(q.boot_limit(53000), 9657321)
            lease = q.Lease()
            lease.renew(50000,55000,60000)
            self.assertEqual(lease.writer_cutoff(),9659321)
            with patch.object(q, "boot", return_value=9659321):
                self.assertEqual(lease.writer_cutoff(),0)
            lease.close()
            self.assertEqual(lease.writer_cutoff(),0)

    def test_wait_rechecks_early_timer_and_never_sleeps_through_clock_loss(self):
        q = self.module()
        self.assertTrue(hasattr(q, "wait_until"))
        with patch.object(q,"elapsed",side_effect=[1000,5930,6000]), patch.object(q.time,"sleep") as sleep:
            q.wait_until(6000)
            self.assertEqual([c.args[0] for c in sleep.call_args_list],[5,0.07])
        with patch.object(q,"elapsed",side_effect=[1000,999]), patch.object(q.time,"sleep"):
            self.assertRaises(ValueError,q.wait_until,6000)

    def test_suspend_and_utc_discontinuity_both_remain_fatal(self):
        q = self.module()
        self.assertTrue(hasattr(q, "suspend_gap"))
        with patch.object(q, "suspend_gap",return_value=10000):
            clock=q.Cadence(1000,1000)
            clock.check(0,1000,1000)
        with patch.object(q, "suspend_gap",return_value=10500):
            self.assertRaises(ValueError,clock.check,1,6000,6000)
        second=q.Cadence(1000,1000)
        second.check(0,1000,1000)
        self.assertRaises(ValueError,second.check,1,7200,6000)

    def test_collect_uses_same_observation_as_the_day_schedule(self):
        q = self.module()
        from persistent import measurement
        self.assertTrue(hasattr(q, "observed_result"))
        future = Mock()
        future.result.return_value = {"done":True}
        with patch.object(q, "elapsed",return_value=1000), patch.object(measurement,"elapsed",return_value=90000):
            self.assertEqual(q.observed_result(future,4500),{"done":True})
            future.result.assert_called_once_with(timeout=3.5)

    def test_measured_application_time_and_disposal_have_distinct_clocks(self):
        q = self.module()
        from persistent import measurement
        cls = self.runner["Measurement"]
        self.assertTrue(hasattr(cls,"observed"))
        with patch.object(q,"elapsed",return_value=1500), patch.object(measurement,"elapsed",return_value=32000):
            item = cls(list("abcdef"),31000,lambda:True,Mock(),1000)
            self.assertEqual(item.observed(),1500)
            self.assertEqual(item.birth,31000)
            self.assertEqual(item.observed_birth,1000)
            self.assertEqual(cls([],31000,lambda:True).observed(),32000)

    def test_lease_cannot_extend_the_same_writer_permit_when_boot_runs_fast(self):
        q = self.module()
        self.assertTrue(hasattr(q.Lease, "writer_cutoff"))
        lease = q.Lease()
        with patch.object(q, "elapsed", return_value=1000), patch.object(q, "boot", return_value=50000):
            lease.renew(1000,6000,10000)
            self.assertEqual(lease.writer_cutoff(),55000)
        with patch.object(q, "elapsed", return_value=5000), patch.object(q, "boot",return_value=54200):
            self.assertEqual(lease.writer_cutoff(),55000)
        with patch.object(q, "elapsed", return_value=5900), patch.object(q, "boot",return_value=55000):
            self.assertFalse(lease.live())

if __name__ == "__main__":
    unittest.main()
