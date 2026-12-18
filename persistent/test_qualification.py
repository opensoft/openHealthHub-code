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
        self.assertEqual(self.api["GROUPS"].get("evidence"), 30)
        with self.assertRaises(ValueError):
            self.api["check_result"]("evidence", [29, 0, 0, 0])

    def test_exact_results(self):
        check = self.api["check_result"]
        check("fast", [28, 0, 0, 0])
        for altered in ([15, 0, 0, 0], [29, 0, 0, 0], [28, 1, 0, 0],
                        [28, 0, 1, 0], [28, 0, 0, 1], [28, False, 0, 0]):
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

    def test_each_installed_drill_required_once(self):
        check = self.api["check_cases"]
        cases = ["test_native_commit_and_fresh_review", "test_native_lost_reply",
                 "test_native_revoke_during_prepare", "test_native_recovered_reply",
                 "test_native_explicit_retry"]
        check(cases)
        for invalid in (cases[:-1], cases + cases[:1], cases[:-1] + ["unverified"]):
            with self.assertRaises(ValueError):
                check(invalid)


if __name__ == "__main__":
    unittest.main()
