"""Regression checks for the 015 review. No live channels or installed actions."""
from contextlib import ExitStack, redirect_stdout
from io import StringIO
from pathlib import Path
from types import SimpleNamespace as Row
import json
import os
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from persistent import rotation as r, guardian, expiry, peer_case
from persistent.trial import Control

q = r.q


class CollectedProof(unittest.TestCase):
    @staticmethod
    def peer_material(i):
        return [{k: f"{i}-{n}-{k}" for k in r.TRUST} for n in range(3)]

    def exercise_peer_sets(self, repeat=None, omit=None):
        heads = ("1"*40, "2"*40, "3"*40)
        frozen = heads, (), b"archive", "4"*64

        def install(i):
            if i == omit:
                return
            rows = self.peer_material(i)
            if repeat and i == repeat[1]:
                rows[2]["link_key"] = f"{repeat[0]}-0-chart_signer"
            with q.fixed_uploads(heads[-1]):
                q.sites.check_sites([row for row in rows for _ in range(2)])

        def drills(source):
            for i in range(8):
                install(i)
            return frozen

        def series(stage):
            trial = stage.plan.kind == "trial"
            for i in (range(8, 10) if trial else range(10, 22)):
                install(i)
            stage.passed = True
            return {"candidate": frozen[-1], "least_margin_ms": 1,
                        "intervals": stage.plan.count, "sets": stage.chain.sets}

        with patch.object(q, "revisions", return_value=heads), patch.object(q, "main", drills), \
                patch.object(q.sites, "check_sites"), patch.object(q, "remember"), \
                patch.object(r.subprocess, "run"), patch.object(expiry, "check"), \
                patch.object(r.trial, "check_clocks"), patch.object(r.Series, "run", series), \
                redirect_stdout(StringIO()):
            return r.qualify(Path("."))

    def test_peer_trust_cannot_repeat_between_any_two_sets(self):
        for first, second in ((0, 7), (7, 8), (8, 9), (8, 10), (1, 21), (10, 11)):
            with self.subTest(first=first, second=second), self.assertRaises(ValueError):
                self.exercise_peer_sets(repeat=(first, second))

    def test_peer_trust_requires_every_set_and_expires_with_run(self):
        for missing in (0, 9, 21):
            with self.subTest(missing=missing), self.assertRaises(ValueError):
                self.exercise_peer_sets(omit=missing)
        for _ in range(2):
            self.assertEqual(self.exercise_peer_sets().get("distinct_peer_keys"), 330)

    def test_concurrent_observations_remain_complete(self):
        import threading
        import time
        from concurrent.futures import ThreadPoolExecutor

        class YieldingStream(StringIO):
            def write(self, text):
                count = super().write(text)
                time.sleep(0.001)
                return count

        sink = YieldingStream()
        barrier = threading.Barrier(3, timeout=5)
        def produce(tag):
            barrier.wait()
            getattr(q, "emit_record", print)(tag, json.dumps([tag, 1]), flush=True)

        labels = ("enrollment", "stop", "completion")
        with redirect_stdout(sink), ThreadPoolExecutor(max_workers=3) as pool:
            list(pool.map(produce, labels))
        self.assertCountEqual(sink.getvalue().splitlines(),
                              [tag+" "+json.dumps([tag, 1]) for tag in labels])

    def test_enrollments_are_unambiguous_after_reordering(self):
        self.assertTrue(hasattr(q, "enrollment_position"))
        key = q.enrollment_position
        rows = [key(name, False, None) for name in q.NATIVE]
        rows.append(key("test_native_failover", True, None))
        for kind, count in (("trial", 2), ("simulation", 12)):
            for index in reversed(range(count)):
                meter = Row(index=index, plan=r.Schedule(kind))
                rows.append(key("test_native_trial", False, meter))
                self.assertEqual(rows[-1], (kind,"test_native_trial","original",index))
        self.assertEqual(len(set(rows)), 23)
        for index in (-1, True, 2):
            row = Row(index=index, plan=r.Schedule("trial"))
            with self.assertRaises(ValueError):
                key("test_native_trial", False, row)

    def test_every_timing_matches_the_observer(self):
        from persistent.simulation import Interval
        self.assertTrue(hasattr(r, "interval_timings"))
        for kind in ("trial", "simulation"):
            plan = r.Schedule(kind)
            times = [[5000*i + n for n in (1, 2, 30)] for i in range(plan.count)]
            rows = [Interval(i, *t, i*3//plan.count, i//2+1, 7-i%2, i%2 == 1,
                             tuple(f"private-{i}-{n}" for n in range(7)), (1,1,1,1,0))
                    for i, t in enumerate(times)]
            self.assertEqual(r.interval_timings(plan, rows, times), times)
            for altered in (times[::96], times[::-1], [[1, 2, 31]]+times[1:],
                            [[True, 2, 30]]+times[1:], times+[times[0]]):
                with self.assertRaises(ValueError):
                    r.interval_timings(plan, rows, altered)

    def test_redacted_installed_observations(self):
        self.assertTrue(hasattr(q, "installation_observation"))
        from hashlib import sha256
        from persistent.custody import DER
        public = DER + b"a"*32
        target = "b"*64
        devices = {k: {"trust": str(i)*64, "identity": "sensitive"}
                   for i, k in enumerate(("hub","chart","practice","direct-chart","direct-practice"), 1)}
        a = q.installation_observation(public, target, devices)
        self.assertEqual(set(a), {"release_key_sha256", "target_sha256", "observer_sha256"})
        self.assertEqual(a["release_key_sha256"], sha256(public).hexdigest())
        self.assertTrue(all(len(v)==64 and int(v, 16) for v in a.values()))
        self.assertNotIn("sensitive", str(a))
        for args in ((public, "c"*64, devices), (DER+b"b"*32, target, devices),
                     (public, target, devices | {"hub":{"trust":"7"*64}})):
            self.assertNotEqual(a, q.installation_observation(*args))
        for args in ((b"", target, devices), (public, "raw", devices), (public, target, {})):
            with self.assertRaises(ValueError):
                q.installation_observation(*args)

    def test_installed_stop_requires_timed_pause_and_observed_fence(self):
        self.assertTrue(hasattr(q, "stop_evidence"))
        good = [30007, 35003, 35014, 35030, 35280, 35291, 35300]
        self.assertEqual(q.stop_evidence(good), good)
        for bad in (None, [], good[1:], good+[35400], good[::-1], [True]+good[1:],
                    [29999]+good[1:], good[:4]+[35030]+good[5:], good[:-1]+["other"]):
            with self.assertRaises(ValueError):
                q.stop_evidence(bad)

    def test_real_response_offsets(self):
        self.assertTrue(hasattr(r, "response_timings"))
        rows = [[2, 3, 11, None, None, 15002], [2, 4, None, 5001, 5010, 15004],
                [3, 4, None, 5001, None, 15009]]
        self.assertEqual(r.response_timings(rows), rows)
        for i, j, value in ((0,2,None), (0,2,5000), (0,3,5010), (1,2,42), (1,3,4999),
                            (1,4,10000), (1,4,5000), (2,4,5021), (2,5,14999), (0,1,True)):
            bad = [row[:] for row in rows]
            bad[i][j] = value
            with self.assertRaises(ValueError):
                r.response_timings(bad)
        for bad in ([], rows[:1], rows[::-1], rows+[rows[0]]):
            with self.assertRaises(ValueError):
                r.response_timings(bad)

    def test_native_closure_requires_successful_peer_exit(self):
        from contextlib import nullcontext
        test = "test_native_cold_restore"
        processes = {str(i): Row(returncode=None) for i in range(7)}
        def cleanup(pairs):
            for key, proc in pairs:
                proc.returncode = int(key == "2")

        with ExitStack() as stack:
            def fake(where, method, **kwargs):
                stack.enter_context(patch.object(where, method, **kwargs))
            fake(q, "fixed_uploads", return_value=nullcontext())
            fake(q, "supervised_io", return_value=nullcontext())
            fake(q.sites.launcher, "cleanup", side_effect=cleanup)
            def install(active, *args, **kwargs):
                active.update(processes)
                return [], []
            fake(q.sites, "install", side_effect=install)
            fake(q, "live_sites", return_value=[])
            fake(q, "exercise")
            fake(q, "Peers", return_value=Row(completed=test, duration=1, failed_at=q.now()-10))
            output = stack.enter_context(redirect_stdout(StringIO()))
            with self.assertRaises(ValueError):
                q.installed(test, None, (), "a"*40)
            self.assertNotIn("closure", output.getvalue())
            self.assertEqual([p.returncode for p in processes.values()], [0,0,1,0,0,0,0])

    def test_standalone_requires_clean_assembly_and_spec_at_entry(self):
        with patch.object(q, "revisions", side_effect=ValueError("dirty")), \
                patch.object(q.build_release, "revision", side_effect=AssertionError("compiled")):
            with self.assertRaisesRegex(ValueError, "dirty"):
                q.main(None)

    def test_input_change_after_installed_drills_blocks_report(self):
        with ExitStack() as stack:
            def fake(module, method, result=None):
                return stack.enter_context(patch.object(module, method, return_value=result))
            heads = q.revisions()
            changed = ("2"*40, "3"*40, heads[-1])
            fake(q, "revisions", heads)
            fake(q.build_release, "revision", heads[-1])
            fake(q.sites, "inputs", ())
            fake(q.sites, "verify_abandonment")
            fake(q, "preflight")
            fake(q, "compile_writer", b"binary")
            fake(q, "package", b"archive")
            fake(q, "control_scope", "1"*64)
            fake(q, "exercise")
            fake(q, "check_cases")
            def change(*args):
                q.revisions.return_value = changed
            fake(q, "installed").side_effect = change
            output = stack.enter_context(redirect_stdout(StringIO()))
            with self.assertRaises(ValueError):
                q.main(None)
            self.assertNotIn("drills verified", output.getvalue())
            from hashlib import sha256
            self.assertIn(sha256(b"archive").hexdigest(), output.getvalue())
            self.assertIn("1"*64, output.getvalue())

    def test_drills_and_trial_share_one_frozen_input(self):
        heads = q.revisions()
        frozen = heads, (), b"archive", "1"*64
        def native(source):
            for i in range(len(q.NATIVE)):
                q.sites.check_sites([row for row in self.peer_material(i) for _ in range(2)])
            return frozen

        with patch.object(q.sites, "check_sites"), \
                patch.object(q, "day_inputs", return_value=frozen) as prepare, \
                patch.object(q, "main", side_effect=native) as drills, \
                patch.object(r.subprocess, "run"), patch.object(expiry, "check"), \
                patch.object(r.trial, "check_clocks"), patch.object(q, "revisions", return_value=heads), \
                patch.object(r, "Series", side_effect=ValueError("trial")) as runner, \
                redirect_stdout(StringIO()):
            path = Path(".")
            with self.assertRaisesRegex(ValueError, "trial"):
                r.qualify(path)
            drills.assert_called_once()
            prepare.assert_not_called()
            self.assertIs(frozen, runner.call_args.args[0])

    def test_response_receipts_require_all_four_successes(self):
        self.assertTrue(hasattr(r, "response_results"))
        cases = ["test_expiry_even_when_poll_is_delayed", "test_proof_crossing_deadline_is_stale",
                 "test_backup_failure_survives_two_healthy_observations",
                 "test_automated_responsive_and_unavailable_cases"]
        ids = ["persistent.test_response.Responses." + case for case in cases]
        for invalid in ([], ids[:-1], ids[:-1] + ids[:1], ids+["extra"], ids[:-1]+["other"]):
            with self.assertRaises(ValueError):
                r.response_results(invalid, 0)
        with self.assertRaises(ValueError):
            r.response_results(ids, 1)
        r.response_results(ids[::-1], 0)

    def test_fixed_target_probe_uses_selected_revision(self):
        import runpy
        path = Path(__file__).with_name("test_qualification.py")
        head = q.revisions()[-1]
        selected = runpy.run_path(str(path))["Qualification"]("test_fixed_target_program")
        selected.setUp()
        with patch.object(q.build_release, "read", wraps=q.build_release.read) as reader:
            selected.test_fixed_target_program()
        self.assertTrue(reader.call_args_list)
        for call in reader.call_args_list:
            self.assertEqual(head, call.args[0])


class Continuity(unittest.TestCase):
    def test_idle_unfenced_writer_requires_current_authority(self):
        control = object.__new__(Control)
        control.failed = control.closed = control.measuring = False
        control.origin, control.birth, control.slot = True, r.now(), 0
        control.actors = Row(origin=r.elapsed(), current=lambda slot: False)
        control.rows = [Row(fenced=False)]
        self.assertFalse(control.live())
        control.rows[-1].fenced = True
        self.assertTrue(control.live())

    def test_guardian_requires_absence_of_retained_identity(self):
        targets = guardian.Targets()
        targets.seen = {"name":"a"*64}
        with patch.object(targets, "present", return_value=[]), \
                patch.object(guardian, "engine", return_value=b"a"*64+b"\n"), \
                patch.object(guardian.time, "sleep"):
            with self.assertRaises(ValueError):
                targets.stop()

    def test_old_worker_rejected_before_start_signature(self):
        segment = object.__new__(r.Segment)
        worker = "a"*64
        segment.series = Row(chain=Row(seen={r.digest(worker)}))
        segment.live = lambda: True
        decision = {"operation": "decide", "payload": json.dumps(
                {"command": {"op": "start", "worker": worker}})}
        with self.assertRaises(ValueError):
            segment.before(decision)

    def test_observer_heartbeat_never_uses_a_spent_read_budget(self):
        clock = Mock(return_value=1)
        stop = Mock()
        def delay(*args, **kwargs):
            clock.return_value = 5002
        stop.beat.side_effect = delay
        with patch.object(expiry.selectors, "DefaultSelector") as make:
            selector = make.return_value.__enter__.return_value
            selector.select.return_value = []
            with self.assertRaises(ValueError):
                expiry.bounded_line(None, 7, 5001, stop, clock=clock)
            selector.select.assert_not_called()

    def test_terminal_deadline_is_in_the_raw_clock_domain(self):
        with patch.object(expiry, "elapsed", return_value=r.elapsed()+40000):
            left, right = os.pipe()
            with os.fdopen(left, "rb", 0) as stream, os.fdopen(right, "wb", 0) as sender:
                sender.write(b"armed\n")
                try:
                    answer = expiry.bounded_line(stream, 7, r.elapsed()+100)
                except ValueError:
                    self.fail("boot offset consumed raw deadline")
                self.assertEqual(answer, b"armed\n")

    def test_partial_record_cannot_exceed_a_single_deadline(self):
        self.assertTrue(hasattr(expiry, "bounded_line"))
        left, right = os.pipe()
        with os.fdopen(left, "rb", 0) as stream, os.fdopen(right, "wb", 0) as sender:
            sender.write(b"arm")
            start = r.elapsed()
            with self.assertRaises(ValueError):
                expiry.bounded_line(stream, 7, start+60)
            self.assertLess(r.elapsed()-start, 500)
            sender.write(b"armed\n")
            self.assertEqual(expiry.bounded_line(stream, 7, r.elapsed()+100), b"armed\n")
            sender.write(b"armed!!")
            deadline = r.elapsed()+100
            with self.assertRaises(ValueError):
                expiry.bounded_line(stream, 7, deadline)


class IndependentObservation(unittest.TestCase):
    def peer(self):
        peer = object.__new__(peer_case.Peers)
        peer.test = "test_native_cold_restore"
        peer.current = lambda: True
        peer.histories = lambda: "history"
        peer.reviewed = True
        peer.query = {"request_id": "nonce"}
        peer.workers = ["first"]
        peer.attestor = b"x"*44
        peer.attest = peer.inspect_journal = lambda _: True
        peer.fence_generation = peer.duration = peer.saved = None
        self.state = {"paused": True, "fenced": True, "reads": 1, "jobs": 1, "settled": 1, "attempts": 1,
                          "checkpoint": "c"*64, "generation": 1}
        return peer

    def test_checkpoint_requires_observed_fence(self):
        peer = self.peer()
        with self.assertRaises(ValueError):
            peer.checkpoint(self.state, "nonce")
        peer.fence_generation = 1
        peer.inspect_journal = lambda _: False
        with self.assertRaises(ValueError):
            peer.checkpoint(self.state, "nonce")

    def test_cold_pause_requires_all_four_final_observations(self):
        from persistent import standby
        for failed in ("writer", "journal", "authority", "expiry", None):
            with self.subTest(failed=failed):
                peer = self.peer()
                peer.saved = self.state, peer.histories()
                peer.original_attestor = b"prior"
                peer.failed_at = 100
                peer.cold_request = "request", "old", 110, 200
                peer.attest = Mock(return_value=failed != "writer")
                peer.inspect_journal = Mock(return_value=failed != "journal")
                status = {"generation": 1, "challenge": "new"}
                with patch.object(standby, "verify_status") as verify, \
                        patch.object(peer_case, "now", return_value=125) as stamp:
                    def current():
                        if peer.inspect_journal.called:
                            if failed == "expiry":
                                stamp.return_value = 200
                            return failed != "authority"
                        return True

                    peer.current = current
                    if failed:
                        with self.assertRaisesRegex(ValueError, "^cold recovery "+failed+"$"):
                            peer.restored(self.state, status)
                        self.assertIsNone(peer.duration)
                    else:
                        self.assertTrue(peer.restored(self.state, status))
                        self.assertEqual(peer.duration, 25)
                    verify.assert_called_once()
                    self.assertIsNone(peer.cold_request)

    def test_cold_restore_rejects_cached_state_alone(self):
        peer = self.peer()
        peer.fence_generation = 1
        peer.checkpoint(self.state, "nonce")
        peer.failed_at = r.now()-10
        with self.assertRaises(ValueError):
            peer.restored(self.state)
        self.assertIsNone(peer.duration)

    def test_disrupted_preflight_always_verifies_disposal(self):
        for error in (q.subprocess.TimeoutExpired("probe", 40), KeyboardInterrupt()):
            proc = Mock()
            proc.communicate.side_effect = error
            with patch.object(q, "target_code", return_value=""), \
                    patch.object(q, "command", return_value=["probe"]), \
                    patch.object(q.subprocess, "Popen", return_value=proc), \
                    patch.object(q.sites.launcher, "cleanup") as cleanup:
                with self.assertRaises(type(error)):
                    q.preflight("a"*40)
                cleanup.assert_called_once()
                [(name, client)] = cleanup.call_args.args[0]
                self.assertRegex(name, r"^ohh-015-probe-[0-9a-f]{32}$")
                self.assertIs(client, proc)

    def test_incomplete_preflight_cleanup_stops_second_probe(self):
        proc = Mock(returncode=0)
        proc.communicate.return_value = b"ready\n", b""
        with patch.object(q, "target_code", return_value=""), \
                patch.object(q, "command", return_value=["probe"]), \
                patch.object(q.subprocess, "Popen", return_value=proc) as launch, \
                patch.object(q.sites.launcher, "removed"), \
                patch.object(q.sites.launcher, "cleanup", side_effect=RuntimeError("unverified")):
            with self.assertRaisesRegex(RuntimeError, "unverified"):
                q.preflight("a"*40)
            launch.assert_called_once()

    def recovery_peer(self, test):
        peer = self.peer()
        del peer.histories
        peer.test, peer.fence_generation = test, 1
        peer.committed = lambda: {"status": "accepted"}
        peer.relay, peer.sites, peer.job = Mock(), [0], {}
        base = {"accepted": 0, "receipts": 0, "events": 0, "deliveries": 0, "billing": 0, "batches": 0, "outbound": 0,
                    "evidence": 0, "encounters": 0}
        peer.before = [base]*3
        observed = dict(base, accepted=1, receipts=1, events=1, deliveries=1, encounters=1, evidence=2)
        peer.snapshots = [observed, base.copy(), base.copy()]
        peer.relay.handle.side_effect = lambda index, op: peer.snapshots[index]
        peer.relay.call.return_value = {"reads": ["nonce"], "receipts": {"first": 1}}
        return peer

    def test_recovery_requires_effect_before_saving_or_returning(self):
        for test in ("test_native_cold_restore", "test_native_failover"):
            for index, field, value in ((0,"evidence",1), (0,"evidence",3), (0,"encounters",0),
                                        (0,"encounters",2), (1,"accepted",1), (2,"events",1)):
                with self.subTest(test=test, pair=index, field=field, value=value):
                    peer = self.recovery_peer(test)
                    ledger = peer.snapshots[index]
                    expected = ledger[field]
                    ledger[field] = value
                    with self.assertRaises(ValueError):
                        peer.checkpoint(self.state, "nonce")
                    self.assertIsNone(peer.saved)
                    ledger[field] = expected
                    peer.checkpoint(self.state, "nonce")
                    self.assertEqual(peer.saved[1], peer.histories())
                    ledger[field] = value
                    with self.assertRaises(ValueError):
                        peer.histories()
                    self.assertIsNone(peer.duration)

    def test_consumed_read_must_match_before_checkpoint_or_handback(self):
        for test in ("test_native_cold_restore", "test_native_failover"):
            for reads in ([], ["foreign"], ["nonce", "extra"], ["nonce", "nonce"]):
                with self.subTest(test=test, reads=reads):
                    peer = self.recovery_peer(test)
                    peer.relay.call.return_value["reads"] = reads
                    with self.assertRaises(ValueError):
                        peer.checkpoint(self.state, "nonce")
                    self.assertIsNone(peer.saved)
                    peer.relay.call.return_value["reads"] = ["nonce"]
                    peer.checkpoint(self.state, "nonce")
                    self.assertIsNotNone(peer.saved)
                    peer.relay.call.return_value["reads"] = reads
                    with self.assertRaises(ValueError):
                        peer.histories()
                    self.assertIsNone(peer.duration)

    def comparison(self, *, direct=None, mediated=None, counters=None):
        peer = self.peer()
        peer.test, peer.duration = "test_native_recovered_reply", 1
        peer.lookup, peer.interrupted = True, None
        peer.job = {"event": {"message_id": "first", "source_event_id": "source", "delivery_id": "delivery"}}
        peer.bindings, peer.sites = [{}, {}, {}], range(3)
        base = {"accepted": 0, "receipts": 0, "events": 0, "deliveries": 0, "billing": 0, "batches": 0, "outbound": 0,
                    "evidence": 0, "encounters": 0}
        peer.before = [base]*3
        good = dict(base, accepted=1, receipts=1, events=1, deliveries=1, encounters=1)
        observed = dict(good, evidence=2) | (mediated or {})
        control = {"message_id": "second", "source_event_id": "other", "delivery_id": "separate"} | (direct or {})
        ledger = {"first": 1}
        peer.relay = Mock()
        peer.relay.call.side_effect = [{"receipts": ledger, "reads": ["nonce"]}, ledger]
        peer.relay.handle.side_effect = [observed, base, base, control, True, True,
                                         "read_final_facts", 1, observed, base, good | (counters or {})]
        return peer

    def test_direct_control_requires_one_independent_complete_effect(self):
        self.assertTrue(self.comparison().compare("nonce"))
        for name, wrong in (("accepted",2), ("receipts",0), ("events",0), ("deliveries",0),
                            ("evidence",1), ("encounters",0), ("billing",1), ("batches",1), ("outbound",1)):
            peer = self.comparison(counters={name: wrong})
            with self.assertRaises(ValueError):
                peer.compare("nonce")
            self.assertEqual(peer.relay.handle.call_count, 11)

    def test_review_requires_exact_encounter_and_evidence(self):
        self.assertTrue(self.comparison().compare("nonce"))
        for field, wrong in (("encounters",0), ("encounters",2), ("evidence",1), ("evidence",3)):
            peer = self.comparison(mediated={field: wrong})
            with self.subTest(field=field, value=wrong):
                with self.assertRaises(ValueError):
                    peer.compare("nonce")
                self.assertEqual(peer.relay.handle.call_count, 3)

    def test_independent_source_message_delivery_and_read(self):
        for field, value in (("source_event_id","source"), ("delivery_id","delivery"),
                             ("message_id","first"), ("source_event_id","delivery"),
                             ("delivery_id","nonce"), ("source_event_id",""), ("message_id",None)):
            peer = self.comparison(direct={field: value})
            with self.subTest(field=field, value=value):
                with self.assertRaises(ValueError):
                    peer.compare("nonce")
                self.assertEqual(peer.relay.handle.call_count, 4)

    def test_historical_authority_never_signs_a_start_or_admission(self):
        for cmd in ({"op": "admit", "item": {"event":{}}},
                    {"op": "start", "worker": "b"*64, "until": r.now()+20000}):
            history = object.__new__(q.History)
            history.test = "test_native_historical_withdrawal"
            history.original = {"delivery_id":"prior"}
            history.job = {"event":{}}
            history.workers, history.used = [], set()
            history.signer = Mock()
            history.signer.sign.return_value = b"proof"
            history.current = lambda: True
            history.window_end = None
            history.window = r.now()+50000
            if cmd["op"] == "admit":
                history.workers.append("a"*64)
            prior = list(history.workers)
            payload = peer_case.canonical({"command": cmd, "generation": len(prior),
                                               "expires": r.now()+1000, "challenge": "c"*64})
            self.assertIsNone(history.decide(payload.decode()))
            history.signer.sign.assert_not_called()
            self.assertEqual(history.workers, prior)

    def test_release_identity_is_approved_outside_both_writer_targets(self):
        self.assertTrue(hasattr(q, "Release"))
        from persistent.synthetic import Signer
        from persistent.exchange import profile
        with ExitStack() as stack:
            head = q.revisions()[-1]
            release = q.Release(stack, head)
            other = Signer(stack)
            members = q.controls()
            raw = profile.inventory(head, members)
            wrong_signature = other.sign(profile.DOMAIN+raw)
            with self.assertRaises(ValueError):
                profile.verified(raw, wrong_signature, members, release.approval)
            for _ in range(2):
                profile.verified(raw, release.sign(profile.DOMAIN+raw), members, release.approval)
            with self.assertRaises(ValueError):
                release.sign(profile.DOMAIN+raw+b" ")

    def test_history_reconciliation_precedes_verified_pause(self):
        for confirmed in (True, False):
            peer = object.__new__(q.Failover)
            peer.__dict__.update(self.peer().__dict__)
            peer.test = "test_native_failover"
            peer.saved = self.state, peer.histories()
            peer.failed_at, peer.rounds, peer.removed = 100, 2, True
            peer.image = Mock(cursor=1, parts=[1])
            peer.verified = Mock(side_effect=[True, confirmed])
            with patch.object(peer_case, "now", side_effect=[123, 128]):
                if confirmed:
                    peer.restored(self.state)
                    self.assertEqual((peer.reconciled_ms, peer.duration), (23, 28))
                else:
                    with self.assertRaises(ValueError):
                        peer.restored(self.state)
                    self.assertIsNone(peer.duration)
            self.assertEqual(peer.verified.call_count, 2)

    def test_rejected_recovery_never_sets_duration(self):
        for offset in (-1, 3_600_001):
            peer = self.peer()
            peer.test = "test_native_failover"
            peer.saved = self.state, peer.histories()
            peer.failed_at = 100
            peer.verified = lambda: True
            with patch.object(peer_case, "now", return_value=100+offset):
                with self.assertRaises(ValueError):
                    peer.restored(self.state)
            self.assertIsNone(peer.duration)

    def test_synthetic_role_keys_stay_separate_during_failover(self):
        with ExitStack() as stack, patch.object(q.sites, "Handoff"):
            peer = q.Failover([], [], stack, "test_native_failover", "c"*64)
            roles = list(peer.roles.values())
            self.assertTrue(all(hasattr(key, "process") for key in roles))
            self.assertEqual(len({key.process.pid for key in roles}), 6)
            self.assertEqual(len({key.public for key in roles}), 6)

    def test_installed_signing_is_bound_to_external_control_approval(self):
        from persistent.custodians import Policy
        import inspect
        self.assertIn("approval", inspect.signature(Policy).parameters)
        from hashlib import sha256
        guide = "a"*64
        payload = json.dumps({"members":{"operator.md":guide}}).encode()
        approval = {"profile": sha256(payload).hexdigest(), "guide": guide}
        signer = Policy("release", approval=approval)
        domain = b"openHealthHub/persistent/profile/v1\0"
        with self.assertRaises(ValueError):
            signer.accept(domain+payload+b" ")
        signer.accept(domain+payload)
        signer = Policy("release", approval=approval | {"guide":"b"*64})
        with self.assertRaises(ValueError):
            signer.accept(domain+payload)

    def test_real_inventory_must_be_read_again_with_stable_container_ids(self):
        from persistent import enrollment as e
        rows = [{"role": role, "site": str(n), "ledger": n, "mount": str(n), "chart_signer": n,
                     "practice_signer": n} for n, role in enumerate(["chart","practice"]*3)]
        names = ["test-"+str(i//2)+"-"+row["role"] for i,row in enumerate(rows)]
        peer = Row(names=names, sites=[Mock(poll=lambda: None) for _ in names],
                   signer=Row(public=b"key"), relay=Mock())
        engine = [{"State": {"Running": True,"Pid": i},"HostConfig": {"Tmpfs": "volatile"}}
                  for i in range(7)]
        e.remember(rows)
        peer.relay.call.side_effect = rows + [rows[0] | {"ledger":99}] + rows[1:]
        with patch.object(e, "engine", return_value=json.dumps(engine)), \
                patch.object(e, "subject", side_effect=lambda name, *_:name):
            view = e.Enrollment(lambda: e.observe(peer, "writer", "image"))
            with self.assertRaises(ValueError):
                view.read()

    def test_same_counts_cannot_hide_substituted_historical_commit(self):
        history = object.__new__(q.History)
        history.original = {"delivery_id": "prior"}
        history.job = {"event": {"route_id": "route", "destination_id": "practice", "delivery_id": "current"}}
        history.current = lambda: True
        history.finished, history.action, history.revision = True, "review_withdrawal", "version"
        history.retained, history.sites = {"evidence":"saved"}, [0,1]
        base = {"accepted": 0, "receipts": 0, "events": 0, "deliveries": 0, "billing": 0, "batches": 0,
                    "outbound": 0, "encounters": 1, "evidence": 1}
        history.prior_counts = [base]*3
        after = dict(base, accepted=1, receipts=1, events=1, deliveries=1)
        for replies in (["a"*64,"a"*64], ["a"*64,"b"*64], [None,"b"*64], ["a"*64,None]):
            history.relay = Mock()
            history.relay.handle.side_effect = [{"count": 2},history.retained,"hold_for_review",
                                                "review_correction_or_void",after,base,base]
            history.relay.call.side_effect = replies
            if replies[0] == replies[1]:
                try:
                    self.assertEqual(history.committed()["delivery_id"], "current")
                except ValueError:
                    self.fail("no committed binding comparison")
            else:
                with self.assertRaises(ValueError):
                    history.committed()

    def test_historical_withdrawal_requires_installed_proof(self):
        self.assertIn("test_native_historical_withdrawal", q.NATIVE)
        with self.assertRaises(ValueError):
            q.check_cases([x for x in q.NATIVE if x != "test_native_historical_withdrawal"])

    def test_withdrawal_grant_checks_prior_each_time(self):
        self.assertTrue(hasattr(q, "History"))
        history = object.__new__(q.History)
        history.original = {"delivery_id": "original"}
        history.job = {"event": {"delivery_id": "withdrawal"}}
        history.relay = Mock()
        history.waiting = False
        grant = {"op": "history", "item": history.job, "prior": "original"}
        history.relay.handle.return_value = False
        self.assertFalse(history.permitted(grant))
        history.relay.handle.return_value = True
        self.assertFalse(history.permitted(grant | {"prior":"other"}))
        self.assertFalse(history.permitted(grant | {"item":{}}))
        self.assertTrue(history.permitted(grant))
        history.relay.handle.return_value = False
        self.assertFalse(history.permitted(grant))

    def test_both_observers_exclude_markers_before_reporting_a_journal(self):
        with patch.object(q.subprocess, "run", return_value=Row(stderr=b"held")) as invoke:
            self.assertFalse(q.inspect_journal("writer", "x"*64))
            query = invoke.call_args.args[0][-1]
        for marker in q.MARKERS:
            self.assertIn(marker.hex(), query)
            self.assertIn(marker.hex(), r.Journal.script)
        self.assertIn(repr(query), r.Journal.script)

    def test_physical_backup_and_output_must_reject_fact_markers(self):
        from persistent import recovery
        from tempfile import TemporaryDirectory
        self.assertTrue(hasattr(recovery, "check_backup"))
        self.assertTrue(hasattr(recovery, "check_private"))
        for marker in (b"encounter-diagnosis", b"confirm_all_diagnoses", b"2026-12-12T10:00:00Z",
                       b"http://hl7.org/fhir/sid/icd-10-cm", b"SYN-123456789abcde"):
            with self.assertRaises(ValueError):
                recovery.check_private(b"error: " + marker + b" after")
            with TemporaryDirectory() as temp:
                path = Path(temp)
                (path / "base").write_bytes(b"0"*65532+marker)
                archive = recovery.cold_image(path)
                with self.assertRaises(ValueError):
                    recovery.check_backup(archive)
        with TemporaryDirectory() as temp:
            path = Path(temp)
            (path / "base").write_bytes(b"parseable"*1000)
            recovery.check_backup(recovery.cold_image(path))

    def test_historical_schedule_entry_is_retired(self):
        with self.assertRaisesRegex(ValueError, "retired"):
            q.qualify_day(None, None, None)

    def test_divergent_installed_inventory_never_reaches_intake(self):
        self.assertTrue(hasattr(q, "Enrollment"))
        captured = {"services": {"chart": {"store":"a"*64}}}
        def inspect():
            return json.loads(json.dumps(captured))
        snapshot = q.Enrollment(inspect)
        captured["services"]["chart"]["store"] = "b"*64
        with self.assertRaises(ValueError):
            snapshot.read()


if __name__ == "__main__":
    unittest.main()
