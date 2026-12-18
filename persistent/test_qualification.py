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
            self.assertNotIn("private-marker", self.api["target_program"]("4359534"))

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
        peer.job = dict(event=dict(message_id="message"))
        peer.retrying = False
        peer.current = peer.absent = lambda: True
        peer.relay = Mock()
        peer.relay.call.return_value = 0
        self.assertTrue(peer.authorize_retry(peer.job["event"], "original"))
        peer.relay.call.assert_called_once_with(peer.sites[0], "due", mid="message", attempt=1)

    def test_all_evidence_units_are_mandatory(self):
        self.assertEqual(self.api["GROUPS"].get("evidence"), 44)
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
            peer.query = dict(request_id="nonce")
            event = dict(delivery_id="a")
            peer.job = dict(event=event)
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
            event = dict(delivery_id="a", message_id="b")
            peer.test = "test_native_explicit_retry"
            peer.sites = [None, None]
            peer.job = dict(event=event)
            peer.attempted = peer.retrying = retrying
            peer.lease_vote = None
            peer.retry_due = now()+2000
            peer.current = peer.absent = lambda: True
            peer.relay = Mock()
            peer.relay.handle.return_value = True
            peer.relay.frames = {}
            if retrying:
                self.assertFalse(peer.permitted(dict(op="lease", delivery="a")))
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
            payload = canonical(dict(command=dict(op=op, delivery="a", nonce="n"),
                                     expires=now()+1000)).decode()
            peer.pending = payload
            until = now()-1
            proof = signer.sign(ACCEPTED + until.to_bytes(8, "big") + payload.encode())
            with self.assertRaises(ValueError):
                peer.accepted(proof.hex(), until=until)
        self.assertIsNone(peer.read_vote)
        self.assertIsNone(peer.lease_vote)
        self.assertFalse(peer.relay.method_calls)

    def test_exact_results(self):
        check = self.api["check_result"]
        check("fast", [39, 0, 0, 0])
        for altered in ([15, 0, 0, 0], [40, 0, 0, 0], [39, 1, 0, 0],
                        [39, 0, 1, 0], [39, 0, 0, 1], [39, False, 0, 0]):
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
        peer = object.__new__(self.api["Peers"])
        peer.completed = peer.saved = peer.failed_at = None
        peer.test = "test_native_failover"
        for operation in ("loss", "witness", "handback"):
            with self.assertRaises(ValueError):
                peer.handle(operation)
        self.assertIsNone(peer.failed_at)

    def test_day_rehearsal_cannot_infer_fence_or_accept_partial_measures(self):
        self.assertIn("rehearse", self.api)
        check = self.api["interval_row"]
        counts = dict(commits=1, receipts=1, reads=1, direct=1, backlog=0, refused=1)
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

    def test_each_installed_drill_required_once(self):
        check = self.api["check_cases"]
        cases = ["test_native_commit_and_fresh_review", "test_native_lost_reply",
                 "test_native_revoke_during_prepare", "test_native_recovered_reply",
                 "test_native_explicit_retry", "test_native_cold_restore",
                 "test_native_failover"]
        check(cases)
        for invalid in (cases[:-1], cases + cases[:1], cases[:-1] + ["unverified"]):
            with self.assertRaises(ValueError):
                check(invalid)


if __name__ == "__main__":
    unittest.main()
