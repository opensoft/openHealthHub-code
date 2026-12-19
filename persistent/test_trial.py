"""The installed relay must prove real history and reject simulated authority gaps."""
from pathlib import Path
import ast
import sys
import unittest
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).parent))
from test_simulation import component

HERE = Path(__file__).resolve().parent


class Trial(unittest.TestCase):
    def setUp(self):
        self.trial = component(self, "trial")

    def test_no_attended_entry_point_or_time_controls(self):
        for path in ("simulation", "trial", "simulated_roles", "warm"):
            tree = ast.parse((HERE / (path+".py")).read_bytes())
            for node in ast.walk(tree):
                if isinstance(node, (ast.Import, ast.ImportFrom)):
                    names = [node.module or ""] if isinstance(node, ast.ImportFrom) else []
                    names.extend(a.name for a in node.names)
                    self.assertTrue(all(n.split(".")[-1] not in
                                    {"live", "live_roles", "handoff", "profile_contact",
                                     "qualify_day", "full_day"} for n in names))
                if isinstance(node, ast.Call):
                    self.assertNotIn(ast.unparse(node.func).split(".")[-1],
                                     {"input", "clock_settime", "clock_settime_ns", "qualify_day"})

    def test_qualification_requires_isolated_trial_signers(self):
        runner = self.trial.q
        self.assertEqual(runner.GROUPS.get("trial_signer"), 8)
        names = runner.expected_ids(runner.revisions()[-1], "trial_signer")
        self.assertEqual(len(set(names)), 8)
        self.assertTrue(all(name.startswith("test_trial_signer.TrialSigning.") for name in names))
        with self.assertRaises(ValueError):
            runner.check_result("trial_signer", [5, 0, 0, 0])

    def test_target_exercises_the_same_installed_sequence(self):
        tree = ast.parse((HERE / "native_case.py").read_bytes())
        methods = {n.name:n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)}
        self.assertIn("test_native_trial", methods)
        calls = {ast.unparse(n.func) for n in ast.walk(methods["test_native_trial"])
                 if isinstance(n, ast.Call)}
        self.assertLessEqual({"self.exchange.deliver", "self.exchange.review",
                         "self.fenced", "self.deny"}, calls)

    def test_deny_without_an_installed_trial_and_drills(self):
        for fixture in (None, {}, {"kind":"trial","intervals":12}, {"elapsed":1440000},
                        {"kind":"simulation","closed":True,"drills":True}):
            with self.assertRaises(ValueError):
                self.trial.qualify(fixture)


class Ledger(unittest.TestCase):
    def setUp(self):
        self.w = component(self, "warm")

    def test_disjoint_direct_counters_and_no_billing_changes(self):
        base = {"accepted": 2, "receipts": 2, "events": 2, "deliveries": 2,
                    "outbound": 0, "billing": 0, "batches": 0, "encounters": 2, "evidence": 2}
        after = {"accepted": 3, "receipts": 3, "events": 3, "deliveries": 3,
                     "outbound": 0, "billing": 0, "batches": 0, "encounters": 3, "evidence": 4}
        self.w.reviewed_effect(base, after)
        for key in ("accepted","receipts","events","deliveries","outbound","billing","batches","evidence","encounters"):
            with self.assertRaises(ValueError):
                self.w.reviewed_effect(base, after | {key:after[key]+1})

    def test_cumulative_receipts_and_fresh_read(self):
        receipts = {"first":"one","new":"two"}
        source = {"reads":["a","b"],"receipts":receipts}
        self.w.histories(source, receipts, {"first":"one"}, "new", {"a","b"})
        for row in (source | {"reads":["a","a"]}, source | {"reads":["a"]},
                    source | {"receipts":{"new":"two"}}):
            with self.assertRaises(ValueError):
                self.w.histories(row, receipts, {"first":"one"}, "new", {"a","b"})
        for previous in ({"first":"substituted"}, receipts, {}):
            with self.assertRaises(ValueError):
                self.w.histories(source, receipts, previous, "new", {"a","b"})

    def test_missing_role_fails_before_effect_or_release(self):
        peer = object.__new__(self.w.Warm)
        peer.control = Mock(measuring=True)
        peer.control.live.return_value = False
        peer.relay = Mock()
        for op in ("notification", "prepare", "commit", "current", "read", "end",
                   "begin", "finish", "confirm", "committed", "final", "accepted", "decide"):
            with self.assertRaises(ValueError):
                peer.handle(op)
            peer.control.live.assert_called_once_with()
            peer.control.live.reset_mock()
        self.assertEqual(peer.relay.mock_calls, [])

    def test_writer_must_retire_on_earliest_bound(self):
        # One early handoff per 20 s for the trial. Two generations in each.
        self.assertEqual([i for i in range(12) if self.w.rotate_after(i, 4)], [1,3,5,7,9,11])
        self.assertTrue(self.w.reserve(57, 0, 234999))
        for args in [(58,0,1), (0,0,235000), (0,50,49), (True,0,0)]:
            with self.assertRaises(ValueError):
                self.w.reserve(*args)


if __name__ == "__main__":
    unittest.main()
