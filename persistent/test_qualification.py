"""The synthetic evidence runner must reject incomplete or substituted results."""
import unittest
from pathlib import Path
import runpy

RUNNER = Path(__file__).with_name("qualify.py")


class Qualification(unittest.TestCase):
    def setUp(self):
        self.assertTrue(RUNNER.is_file(), "missing repeatable 015 harness")
        self.api = runpy.run_path(str(RUNNER))

    def test_counts_without_success_ids_are_not_evidence(self):
        self.assertIn("successes", self.api)
        check = self.api["successes"]
        for ids, exceptional in ((["a", "a"], 0), (["a", "b"], 1), (["a", "c"], 0)):
            with self.assertRaises(ValueError):
                check(["a", "b"], ids, exceptional)

    def test_relay_must_own_final_observation(self):
        self.assertIn("verify_completion", self.api)
        check = self.api["verify_completion"]
        for missing in (None, "test_native_revoke_during_prepare"):
            with self.assertRaises(ValueError):
                check("test_native_lost_reply", missing)

    def test_reject_unknown_private_diagnostic(self):
        self.assertIn("diagnostic", self.api)
        with self.assertRaisesRegex(ValueError, "^target failure$"):
            self.api["diagnostic"]({"failed": "private-marker", "at": "private-marker"})

    def test_fixed_target_program(self):
        self.assertIn("target_program", self.api)
        from unittest.mock import patch
        with patch.object(Path, "read_text", return_value="private-marker"):
            head = self.api["revisions"]()[-1]
            expected = self.api["build_release"].read(head, "persistent/target_case.py").decode()
            self.assertEqual(expected, self.api["target_program"](head))
            self.assertNotIn("private-marker", expected)

    def test_relay_refuses_stale_practice_revision(self):
        from unittest.mock import Mock
        cls = self.api["Peers"]
        peers = object.__new__(cls)
        peers.packet = object()
        peers.relay = Mock()
        peers.relay.handle.side_effect = [
            {"diagnosis_count": 1, "revision": "a"*64}, "hold_for_review"]
        self.assertFalse(peers.end(True))
        peers.relay.handle.assert_called_with(0, "status", visit=0, revision="a"*64)

    def test_native_retry_wait_uses_inherited_schedule(self):
        from unittest.mock import Mock
        peer = object.__new__(self.api["Peers"])
        peer.test = "test_native_explicit_retry"
        peer.sites = [object()]
        peer.interrupted = "original"
        peer.job = {"event": {"message_id": "message"}}
        peer.retrying = False
        peer.current = peer.absent = lambda: True
        peer.relay = Mock()
        peer.relay.call.return_value = 0
        self.assertTrue(peer.authorize_retry(peer.job["event"], "original"))
        peer.relay.call.assert_called_once_with(peer.sites[0], "due", mid="message", attempt=1)

    def test_all_evidence_units_are_mandatory(self):
        self.assertEqual(self.api["GROUPS"].get("evidence"), 51)
        with self.assertRaises(ValueError):
            self.api["check_result"]("evidence", [29, 0, 0, 0])

    def test_recovery_requires_independent_pause_and_clock(self):
        self.assertIn("test_native_cold_restore", self.api["NATIVE"])
        self.assertTrue(hasattr(self.api["Peers"], "restored"))

    def test_missing_replayed_or_late_observer_vote_blocks_chart_access(self):
        from unittest.mock import Mock
        from persistent.exchange import now
        for expires in (None, now()-1, now()+5000):
            peer = object.__new__(self.api["Peers"])
            peer.query = {"request_id": "nonce"}
            event = {"delivery_id": "a"}
            peer.job = {"event": event}
            peer.packet = None
            peer.current = lambda: True
            peer.relay = Mock()
            peer.relay.handle.return_value = {"packet": "private-marker", "request_id": "nonce"}
            if expires is not None:
                peer.read_vote = ("a", "nonce", expires)
            if expires and expires > now():
                self.assertTrue(peer.read(event, "nonce"))
                peer.relay.reset_mock()
            with self.assertRaises(ValueError):
                peer.read(event, "nonce")
            peer.relay.handle.assert_not_called()

    def test_prepare_requires_live_lease_and_eligible_retry(self):
        from unittest.mock import Mock
        from persistent.exchange import now
        for retrying in (True, False):
            peer = object.__new__(self.api["Peers"])
            event = {"delivery_id": "a", "message_id": "b"}
            peer.test = "test_native_explicit_retry"
            peer.sites = [None, None]
            peer.job = {"event": event}
            peer.attempted = peer.retrying = retrying
            peer.lease_vote = None
            peer.retry_due = now()+2000
            peer.current = peer.absent = lambda: True
            peer.relay = Mock()
            peer.relay.handle.return_value = True
            peer.relay.frames = {}
            if retrying:
                self.assertFalse(peer.permitted({"op": "lease", "delivery": "a"}))
            with self.assertRaises(ValueError):
                peer.prepare(event)
            self.assertFalse(peer.relay.method_calls)

    def test_escalation_requires_its_own_live_clock(self):
        self.assertEqual(self.api["GROUPS"].get("stop"), 1)

    def test_observer_refuses_unverified_writer_replacement(self):
        from unittest.mock import Mock
        cls = self.api["Peers"]
        peer = object.__new__(cls)
        peer.waiting, peer.packet = False, None
        peer.attestor = b"previous"
        peer.attest = Mock(return_value=False)
        with self.assertRaises(ValueError):
            peer.opened("ab"*32)
        self.assertEqual(peer.attestor, b"previous")
        peer.attest.assert_called_once_with("ab"*32)

    def test_observer_rejects_expired_writer_even_with_fresh_request(self):
        from persistent.exchange import now, canonical
        from persistent.synthetic import Signer
        from contextlib import ExitStack
        from unittest.mock import Mock
        peer = object.__new__(self.api["Peers"])
        signer = Signer(self.enterContext(ExitStack()))
        peer.attestor = signer.public
        peer.lease_vote = peer.read_vote = None
        peer.relay = Mock()
        from persistent.exchange import ACCEPTED
        for op in ("read", "lease"):
            payload = canonical({"command": {"op": op, "delivery": "a", "nonce": "n"},
                                     "expires": now()+1000}).decode()
            peer.pending = payload
            until = now()-1
            proof = signer.sign(ACCEPTED + until.to_bytes(8, "big") + payload.encode())
            hex_proof = proof.hex()
            with self.assertRaises(ValueError):
                peer.accepted(hex_proof, until=until)
        self.assertIsNone(peer.read_vote)
        self.assertIsNone(peer.lease_vote)
        self.assertFalse(peer.relay.method_calls)

    def test_exact_results(self):
        check = self.api["check_result"]
        check("fast", [41, 0, 0, 0])
        for altered in ([15, 0, 0, 0], [39, 0, 0, 0], [41, 1, 0, 0],
                        [41, 0, 1, 0], [41, 0, 0, 1], [41, False, 0, 0]):
            with self.assertRaises(ValueError):
                check("fast", altered)

    def test_recovery_and_retry_are_required(self):
        names = ("test_native_recovered_reply", "test_native_explicit_retry")
        for case in names:
            with self.subTest(case=case):
                self.assertIn(case, self.api["NATIVE"])
                with self.assertRaises(ValueError):
                    self.api["check_cases"]([name for name in self.api["NATIVE"] if name != case])

    def test_no_inferred_recovery_or_retry(self):
        from unittest.mock import Mock
        cls = self.api["Peers"]
        for operation in ("recovered", "authorize_retry"):
            with self.subTest(operation=operation):
                self.assertTrue(hasattr(cls, operation))
                peer = object.__new__(cls)
                peer.test = "test_native_lost_reply"
                peer.completed = None
                peer.relay = Mock()
                with self.assertRaises(ValueError):
                    peer.handle(operation)
                self.assertFalse(peer.relay.method_calls)

    def test_host_replacement_requires_retired_target(self):
        self.assertIn("test_native_failover", self.api["NATIVE"])
        check = self.api["confirm_target"]
        tag = "ohh-015-writer-"+"a"*32
        row = {"Id": "b"*64, "Image": self.api["sandbox"].image("target"),
               "Name": "/"+tag, "Config": {"Labels": {"ohh.007": tag}},
               "State": {"Running": True}, "HostConfig": {"AutoRemove": True}}
        self.assertEqual(check(tag, row), row["Id"])
        for change in ({"Id": ""}, {"Image": "wrong"}, {"Name": "/other"},
                       {"State": {"Running": False}}, {"Config": {"Labels": {}}},
                       {"HostConfig": {"AutoRemove": False}}):
            with self.assertRaises(ValueError):
                check(tag, row | change)
        with self.assertRaises(ValueError):
            check("other", row | {"Name": "/other", "Config": {"Labels": {"ohh.007": "other"}}})

    def test_no_automatic_rollback_or_forged_turnover(self):
        self.assertIn("test_native_failover", self.api["NATIVE"])
        peer = object.__new__(self.api["Failover"])
        peer.completed = peer.failed_at = peer.duration = peer.grant = None
        peer.saved = ({"checkpoint": "a"*64}, "peers")
        peer.test = "test_native_failover"
        for operation in ("loss", "witness", "handback"):
            with self.assertRaises(ValueError):
                peer.handle(operation)
        self.assertIsNone(peer.failed_at)

    def test_day_rehearsal_cannot_infer_fence_or_accept_partial_measures(self):
        self.assertIn("rehearse", self.api)
        check = self.api["interval_row"]
        counts = {"commits": 1, "receipts": 1, "reads": 1, "direct": 1, "backlog": 0, "refused": 1}
        from persistent.endurance import METRICS
        row = check(counts, 50000, 1024, True, True)
        self.assertEqual(set(row), METRICS | {"fenced", "removed"})
        for invalid in ((counts, 50000, 1024, False, True), (counts, 50000, 1024, True, False),
                        (counts, 300000, 1024, True, True), (counts, 50000, 0, True, True),
                        (counts | {"reads": True}, 50000, 1024, True, True),
                        (counts | {"direct": 0}, 50000, 1024, True, True),
                        (counts | {"extra": "private"}, 50000, 1024, True, True)):
            with self.assertRaises(ValueError):
                check(*invalid)

    def test_no_substitute_of_unsigned_or_early_handback(self):
        self.assertIn("Failover", self.api)
        cls = self.api["Failover"]
        peer = object.__new__(cls)
        peer.duration = None
        peer.test = "test_native_failover"
        peer.completed = None
        with self.assertRaises(ValueError):
            peer.handback()
        with self.assertRaises(ValueError):
            peer.handle("loss")

    def test_rehearsal_rejects_missing_or_repeated_ticks(self):
        self.assertIn("PulseTrain", self.api)
        clock = self.api["PulseTrain"](1000)
        clock.sample(1000)
        self.assertEqual(clock.samples, 1)
        with self.assertRaises(ValueError):
            clock.sample(11000)
        with self.assertRaises(ValueError):
            clock.sample(6000)
        other = self.api["PulseTrain"](1000)
        other.sample(1000)
        with self.assertRaises(ValueError):
            other.sample(3100)

    def test_rehearsal_must_prove_explicit_pause_and_fence(self):
        self.assertIn("verify_fence", self.api)
        verify = self.api["verify_fence"]
        with self.assertRaises(ValueError):
            verify(None, None)
        with self.assertRaises(ValueError):
            verify({"paused": True, "fenced": True}, None)

    def test_observer_cannot_report_healthy_from_only_a_marker(self):
        from unittest.mock import Mock
        cls = self.api["Failover"]
        peer = object.__new__(cls)
        peer.removed = True
        peer.attestor = b"replacement"
        peer.former = b"prior"
        peer.saved = ({"checkpoint": "a"*64}, "peers")
        peer.current = lambda: True
        peer.histories = lambda: "peers"
        peer.attest = Mock(return_value=True)
        peer.inspect_journal = Mock(return_value=False)
        self.assertFalse(peer.verified())
        peer.inspect_journal.assert_called_once()

    def test_stalled_writer_cannot_reuse_recovery_observation(self):
        self.assertIn("observe_round", self.api)
        verify = self.api["observe_round"]
        challenge = "b"*64
        check = {"checkpoint": "a"*64, "paused": True, "fenced": True, "generation": 2}
        for change in ({"paused": False}, {"generation": True}, {"checkpoint": "c"*64}):
            with self.assertRaises(ValueError):
                verify(check, check | change, challenge, "d"*64)
        with self.assertRaises(ValueError):
            verify(check, check, challenge, challenge)

    def test_indeterminate_or_later_state_blocks_cut_and_return(self):
        self.assertIn("sealed_journal", self.api)
        check = self.api["sealed_journal"]
        for code, digest in ((1, "a"*64), (0, "b"*64), (0, "")):
            self.assertFalse(check("a"*64, code, digest.encode()))
        self.assertTrue(check("a"*64, 0, b"a"*64))

    def test_stop_does_not_depend_on_participant_availability(self):
        from contextlib import ExitStack
        from persistent.exchange import Session, canonical, now
        from persistent.synthetic import Signer
        stack = self.enterContext(ExitStack())
        peer = object.__new__(self.api["Failover"])
        peer.roles = {r: Signer(stack) for r in ("operator", "fence", "source")}
        peer.current = lambda: False
        peer.point = None
        for role, action in (("operator", "pause"), ("fence", "fence"), ("source", "start")):
            request = Session.domain + canonical({"expires": now()+1000, "command": {"op": action}})
            if role == "source":
                packet = request.hex()
                with self.assertRaises(ValueError):
                    peer.sign_role(role, packet)
            else:
                proof = peer.sign_role(role, request.hex())
                self.assertEqual(len(bytes.fromhex(proof)), 64)

    def test_emergency_role_survives_availability_loss(self):
        from contextlib import ExitStack
        from persistent.custody import ExternalStop
        from persistent.synthetic import Signer, fresh
        signer = Signer(self.enterContext(ExitStack()))
        peer = object.__new__(self.api["Failover"])
        peer.roles = {"fence": signer}
        peer.current = lambda: False
        peer.scope = fresh()
        seen = []
        def request(scope):
            ability = ExternalStop(scope, signer.public, lambda: 2, 1, 3, lambda: seen.append(1))
            ability.fence(lambda msg: bytes.fromhex(peer.sign_role("fence", msg.hex())))
        request(peer.scope)
        self.assertEqual(seen, [1])
        other = fresh()
        with self.assertRaises(ValueError):
            request(other)
        self.assertEqual(seen, [1])

    def test_ready_peer_does_not_approve_its_own_return(self):
        peer = object.__new__(self.api["Failover"])
        peer.duration, peer.approved, peer.grant = 100, False, None
        peer.ready = lambda: True
        with self.assertRaises(ValueError):
            peer.handback()
        self.assertFalse(peer.approved)

    def test_external_handover_expiry_scope_and_replay(self):
        from contextlib import ExitStack
        from persistent.synthetic import Signer, fresh
        from persistent.exchange import now
        self.assertIn("Handover", self.api)
        kind = self.api["Handover"]
        stack = self.enterContext(ExitStack())
        signer, other = Signer(stack), Signer(stack)
        row = {"scope": fresh(), "checkpoint": fresh(), "worker": fresh(),
                   "generation": 2, "path": "persistent", "origin": fresh()}
        for change in ({"generation": 3}, {"path": "direct"}, {"checkpoint": fresh()},
                       {"worker": fresh()}, {"scope": fresh()}, {"origin": fresh()}):
            grant = kind(signer.public, row, now()+9000)
            proof = signer.sign(grant.request)
            with self.assertRaises(ValueError):
                grant.consume(row | change, proof)
        grant = kind(signer.public, row, now()+8000)
        wrong_signature = other.sign(grant.request)
        with self.assertRaises(ValueError):
            grant.consume(row, wrong_signature)
        expired = now()-1
        with self.assertRaises(ValueError):
            kind(signer.public, row, expired)
        grant = kind(signer.public, row, now()+9000)
        proof = signer.sign(grant.request)
        self.assertTrue(grant.consume(row, proof))
        with self.assertRaises(ValueError):
            grant.consume(row, proof)

    def test_fence_only_consumes_fresh_correct_signed_pair(self):
        from contextlib import ExitStack
        from persistent.synthetic import Signer, fresh
        from persistent.exchange import ACCEPTED, now, canonical
        stack = self.enterContext(ExitStack())
        signer, other = Signer(stack), Signer(stack)
        peer = object.__new__(self.api["Peers"])
        peer.attestor, peer.used, peer.workers = signer.public, set(), ["one"]
        peer.fence_generation = None
        verify = self.api["verify_fence"]
        def entry(op, key=signer, generation=1, age=1500, challenge=None):
            until = now()+age
            msg = canonical({"command": {"op": op}, "challenge": challenge or fresh(),
                                 "generation": generation, "expires": until, "checkpoint": fresh()})
            proof = key.sign(ACCEPTED+until.to_bytes(8, "big")+msg)
            return [msg.decode(), proof.hex(), until]
        ch = fresh()
        pause = entry("pause", challenge=ch)
        for bad in (entry("pause"), entry("fence", generation=True), entry("fence", generation=2),
                    entry("fence", age=-1), entry("fence", other), entry("fence", challenge=ch)):
            with self.assertRaises(ValueError):
                verify([pause, bad], peer)
            self.assertFalse(peer.used)
            self.assertIsNone(peer.fence_generation)
        pair = [pause, entry("fence")]
        self.assertTrue(verify(pair, peer))
        with self.assertRaises(ValueError):
            verify(pair, peer)

    def test_measurement_requires_live_tick_and_deadline(self):
        self.assertIn("PulseTrain", self.api)
        train = self.api["PulseTrain"](5000)
        self.assertFalse(train.permits(5000))
        train.sample(5000)
        self.assertTrue(train.permits(9999))
        self.assertFalse(train.permits(10000))
        train.sample(10100)
        self.assertFalse(train.permits(10099))
        train.stop()
        self.assertFalse(train.permits(10101))
        with self.assertRaises(ValueError):
            train.sample(15000)

    def test_measured_cohort_requires_all_seven_absences(self):
        self.assertIn("disposal", self.api)
        close = self.api["disposal"]
        names = ["site"+str(n) for n in range(6)] + ["writer"]
        for bad in (names[:-1], names[:-1]+names[:1]):
            with self.assertRaises(ValueError):
                close(bad, 0, 1000, lambda _: True)
        for end in (86400001, -1):
            with self.assertRaises(ValueError):
                close(names, 0, end, lambda _: True)
        with self.assertRaises(ValueError):
            close(names, 0, 1000, lambda tag: tag != "site2")
        self.assertTrue(close(names, 0, 1000, lambda _: True))

    def test_measured_set_needs_live_supplied_authority_before_work(self):
        self.assertIn("rehearse", self.api)
        from unittest.mock import Mock
        guards = Mock()
        guards.pulse.side_effect = ValueError("no grant")
        task = Mock()
        with self.assertRaises(ValueError):
            self.api["rehearse"](task, guards)
        guards.halt.assert_called_once()
        task.assert_not_called()

    def test_measurement_must_hold_on_observed_saturation(self):
        self.assertIn("capacity", self.api)
        check = self.api["capacity"]
        self.assertEqual(check([(1024, 0, 0)]*7), (7168, 0))
        for bad in ([(123, 0, 0)]*6, [(1024, 1, 0)]*7,
                    [(1024, 0, 1)]*7, [(0, 0, 0)]*7):
            with self.assertRaises(ValueError):
                check(bad)

    def test_only_six_live_sites_may_enter_the_meter(self):
        from unittest.mock import Mock
        self.assertIn("live_sites", self.api)
        helper = self.api["live_sites"]
        active = {"run-approval": Mock()}
        active["run-approval"].poll.return_value = 0
        group = [Mock() for _ in range(6)]
        for i, proc in enumerate(group):
            proc.poll.return_value = None
            active[str(i)] = proc
        self.assertEqual(set(helper(active, group)), set("012345"))
        with self.assertRaises(ValueError):
            helper(active, group[:-1]+group[:1])
        active["run-approval"].poll.return_value = None
        with self.assertRaises(ValueError):
            helper(active, group)

    def test_scope_at_enrollment_arms_stop_before_any_backup(self):
        from contextlib import ExitStack
        from unittest.mock import patch
        from persistent.custody import ExternalStop
        from persistent.synthetic import fresh
        self.assertIn("control_scope", self.api)
        scope = self.api["control_scope"]("a"*40)
        stack = self.enterContext(ExitStack())
        with patch.object(self.api["sites"], "Handoff"):
            peer = self.api["Failover"]([], [], stack, "test_native_failover", scope)
        peer.current = lambda: False
        seen = []
        stop = ExternalStop(scope, peer.roles["fence"].public, lambda: 3, 0, 5,
                            lambda: seen.append(1))
        stop.fence(lambda msg: bytes.fromhex(peer.sign_role("fence", msg.hex())))
        self.assertEqual(seen, [1])
        self.assertIsNone(peer.point)

    def test_last_live_tick_can_still_collect_finished_task(self):
        from unittest.mock import Mock, patch
        self.assertIn("collect", self.api)
        from persistent import measurement
        for due in (300000, 600000):
            for end in (due-4000, due):
                task = Mock()
                task.result.return_value = {"complete": True}
                with patch.object(measurement, "elapsed", side_effect=[due-4900, end]):
                    if end == due:
                        with self.assertRaises(ValueError):
                            measurement.collect(task, due)
                    else:
                        self.assertEqual(measurement.collect(task, due), {"complete": True})
                task.result.assert_called_once_with(timeout=4.9)

    def test_lost_pulse_halts_before_join_and_interrupts_wait(self):
        from unittest.mock import Mock, patch
        from persistent import measurement
        self.assertIn("run_tasks", self.api)
        calls = []
        guard = Mock()
        guard.halt.side_effect = lambda: calls.append("halt")
        with patch.object(measurement, "ThreadPoolExecutor") as pool:
            pool.return_value.__exit__.side_effect = lambda *args: calls.append("join")
            def fail_task():
                with measurement.run_tasks(guard):
                    raise ValueError("task failed")

            with self.assertRaisesRegex(ValueError, "^task failed$"):
                fail_task()
        self.assertEqual(calls, ["halt", "join"])
        with self.assertRaises(ValueError):
            self.api["check_live"](lambda: False)

    def test_resume_is_only_returned_after_writer_confirms(self):
        from contextlib import ExitStack
        from persistent.synthetic import Signer, fresh
        from persistent.exchange import now, canonical, ACCEPTED
        peer = object.__new__(self.api["Failover"])
        peer.approved, peer.returned = True, False
        peer.ready = lambda: True
        peer.grant = type("Grant", (), {"expires": now()+10000})()
        peer.successor = fresh()
        cmd = {"op": "resume"}
        self.assertTrue(peer.permitted(cmd))
        self.assertFalse(peer.returned)
        signer = Signer(self.enterContext(ExitStack()))
        peer.attestor = signer.public
        until = now()+1500
        payload = canonical({"command": cmd, "checkpoint": peer.successor,
                                 "generation": 2, "expires": until})
        peer.pending = payload.decode()
        with self.assertRaises(ValueError):
            peer.accepted("00"*64, until)
        self.assertFalse(peer.returned)
        peer.pending = payload.decode()
        signed = signer.sign(ACCEPTED + until.to_bytes(8, "big") + payload)
        self.assertTrue(peer.accepted(signed.hex(), until))
        self.assertTrue(peer.returned)
        hex_proof = signed.hex()
        with self.assertRaises(ValueError):
            peer.accepted(hex_proof, until)

    def test_no_resume_may_outlive_handover(self):
        from contextlib import ExitStack
        from persistent.synthetic import Signer, fresh
        from persistent.exchange import now, canonical, Session
        peer = object.__new__(self.api["Failover"])
        peer.approved, peer.returned, peer.point = True, False, None
        peer.current = peer.ready = lambda: True
        peer.roles = {"approver": Signer(self.enterContext(ExitStack()))}
        peer.successor = fresh()
        peer.grant = type("Grant", (), {"expires": now()+1000})()
        request = {"command": {"op": "resume"}, "checkpoint": peer.successor,
                       "generation": 2, "expires": now()+1800}
        packet = (Session.domain+canonical(request)).hex()
        with self.assertRaises(ValueError):
            peer.sign_role("approver", packet)

    def test_recovery_needs_live_process_signature_even_with_expected_storage(self):
        from persistent.synthetic import fresh
        self.assertIn("verify_status", self.api)
        verify = self.api["verify_status"]
        for evidence in (None, {"observation": "00"*64}):
            scope = fresh()
            worker = fresh()
            with self.assertRaises(ValueError):
                verify(b"no-key", evidence, scope, worker, 1000, 2000)

    def test_each_installed_drill_required_once(self):
        check = self.api["check_cases"]
        cases = ["test_native_commit_and_fresh_review", "test_native_lost_reply",
                 "test_native_revoke_during_prepare", "test_native_recovered_reply",
                 "test_native_explicit_retry", "test_native_cold_restore",
                 "test_native_failover", "test_native_historical_withdrawal"]
        self.assertEqual(tuple(cases), self.api["NATIVE"])
        check(cases)
        for invalid in (cases[:-1], cases + cases[:1], cases[:-1] + ["unverified"]):
            with self.assertRaises(ValueError):
                check(invalid)


if __name__ == "__main__":
    unittest.main()
