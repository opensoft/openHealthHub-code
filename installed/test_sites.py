"""Offline controls and the installed IP1/IP2 cases. No site arguments."""
import importlib
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))


class Installation(unittest.TestCase):
    def setUp(self):
        self.assertTrue((HERE / "run.py").is_file(), "installed qualification launcher missing")
        self.runner = importlib.import_module("installed.run")

    def inventory(self):
        return [dict(role=role, app="open_"+role, version="0.1.0",
                     site=f"s{i}.localhost", ledger=str(i), redis=str(i),
                     tables=23, network=str(i), pid=str(i), mount=str(i), ipc=str(i),
                     token=str(i), retired=True, digest=self.runner.PACKAGES[role],
                     pair=str(i//2), key=str(i//2), link=str(i//2), tenant=str(i//2),
                     scope=str(i//2), link_key="LK"+str(i//2),
                     facts=self.runner.FACTS, link_pin=self.runner.LINK,
                     mapping=self.runner.MAPPING)
                for i, role in enumerate(("chart", "practice")*3)]

    def test_exact_inventory(self):
        rows = self.inventory()
        self.runner.check_sites(rows)
        for invalid in ([], rows[:-1], rows + rows[:1], rows[::-1]):
            with self.assertRaises(ValueError):
                self.runner.check_sites(invalid)

    def test_distinct_sites(self):
        for field in ("site", "ledger", "redis", "network", "pid", "ipc", "mount", "token"):
            with self.subTest(field=field), self.assertRaises(ValueError):
                rows = self.inventory()
                rows[3][field] = rows[0][field]
                self.runner.check_sites(rows)

    def test_distinct_relationships(self):
        for field in ("key", "link", "pair", "tenant"):
            with self.subTest(field=field), self.assertRaises(ValueError):
                rows = self.inventory()
                rows[4][field] = rows[5][field] = rows[0][field]
                self.runner.check_sites(rows)

    def test_peer_subject_mismatch(self):
        for field in ("scope", "link_key"):
            with self.subTest(field=field), self.assertRaises(ValueError):
                rows = self.inventory()
                rows[1][field] = "different"
                self.runner.check_sites(rows)

    def test_refuse_mismatch(self):
        for field, value in (("version", "0.0.0"), ("retired", 1), ("role", "practice"),
                             ("tables", 22), ("digest", "modified"), ("app", "simulator"),
                             ("key", "foreign"), ("link", "foreign"), ("facts", "1.0"),
                             ("link_pin", "other"), ("mapping", "other"), ("token", "")):
            with self.subTest(field=field), self.assertRaises(ValueError):
                rows = self.inventory()
                rows[0][field] = value
                self.runner.check_sites(rows)

    def test_false_success_and_redaction(self):
        cases = self.runner.CASES
        self.assertTrue(cases)
        self.assertIn("test_activation", cases)
        self.assertIn("test_foreign_relationship", cases)
        ordered = sorted(cases)
        self.assertEqual(self.runner.count(ordered), len(cases))
        for invalid in (ordered[1:], ordered+ordered[:1], ordered+["synthetic-sensitive"]):
            with self.assertRaises(ValueError) as caught:
                self.runner.count(invalid)
            self.assertNotIn("synthetic-sensitive", str(caught.exception))

    def test_pinned_sources(self):
        with self.assertRaises(ValueError):
            self.runner.verify_package("chart", {"open_chart/hooks.py": b"synthetic"})
        with self.assertRaises(ValueError):
            self.runner.verify_package("practice", {"../open_practice/__init__.py": b""})

    def test_untrusted_source_location(self):
        with self.assertRaises(ValueError):
            self.runner.package(HERE, "practice")
        with self.assertRaises(ValueError):
            self.runner.package(HERE, "other")

    def test_live_authority(self):
        with patch.object(sys, "path", [str(HERE.parent/"tests"), str(HERE.parent/"participant"),
                                        str(HERE.parent/"frappe_qualification"), *sys.path]):
            control = importlib.import_module("control")
        binding = {"route_id": "assigned", "link_id": "current"}
        adapter = control.Adapter(binding)
        with patch.object(control, "rpc", side_effect=[True, False, "yes"]) as observe:
            self.assertIs(adapter.call(op="grant", id="assigned"), True)
            self.assertIs(adapter.call(op="grant", id="assigned"), False)
            self.assertIs(adapter.call(op="grant", id="assigned"), False)
            self.assertIs(adapter.call(op="grant", id="foreign"), False)
            self.assertEqual(observe.call_count, 3)
            observe.assert_called_with(authority=binding)

    def test_bounded_preflight_evidence(self):
        self.assertTrue(hasattr(self.runner, "verify_preflight"), "unfiltered preflight stream")
        for text in (b"", b"unapproved", b"Entry preflight passed.\n"):
            with self.assertRaises(ValueError):
                self.runner.verify_preflight(text)

    def test_schema_readiness(self):
        with patch.object(sys, "path", [str(HERE.parent/"tests"), str(HERE.parent/"participant"),
                                        str(HERE.parent/"frappe_qualification"), *sys.path]):
            control = importlib.import_module("control")
        old, new = "pilot_"+"a"*32, "pilot_"+"b"*32
        self.assertTrue(hasattr(control, "new_schema"), "observer assumes immediate database readiness")
        with patch.object(control, "select", side_effect=[old, old, old+"\n"+new]):
            self.assertEqual(control.new_schema({old}), new)
        with patch.object(control, "select", return_value=old+"\n"+new):
            with self.assertRaises(RuntimeError):
                control.new_schema(set())
        with patch.object(control, "select", return_value=old):
            with self.assertRaises(TimeoutError):
                control.new_schema({old}, limit=0.01)

    def test_control_fault_is_not_a_diagnostic(self):
        request = {"index": 0, "operation": "disturb", "fault": "restore"}
        with patch.object(self.runner.launcher, "receive", return_value=request):
            self.assertEqual(self.runner.receive(None), request)
        with patch.object(self.runner.launcher, "receive", return_value={"fault": 32, "file": "siteio"}):
            with self.assertRaises(self.runner.Failure):
                self.runner.receive(None)
        with patch.object(self.runner.launcher, "receive", return_value={"fault": 32, "file": "private"}):
            with self.assertRaises(ValueError):
                self.runner.receive(None)

    def test_safe_location(self):
        self.assertTrue(hasattr(self.runner, "location"), "unlocated installed failure")
        self.assertEqual(self.runner.location("AssertionError control.py@81"), ("control", 81))
        self.assertEqual(self.runner.location("secret.py@37"), ("qualification", 0))
        self.assertEqual(self.runner.location("control.py@81 test_activation.py@42"), ("test_activation", 42))

    def test_installed_delivery_roster(self):
        expected = {"test_atomic_final", "test_lost_reply", "test_y_unproven", "test_z_no_shortcut"}
        self.assertTrue(expected <= self.runner.CASES, "missing installed delivery cases")

    def test_release_needs_fresh_proof(self):
        with patch.object(sys, "path", [str(HERE.parent/"tests"), str(HERE.parent/"participant"),
                                        str(HERE.parent/"frappe_qualification"), *sys.path]):
            control = importlib.import_module("control")
        adapter = control.Adapter({"route_id": "bound"})
        self.assertIs(adapter.call(op="release", id="unrelated"), False)
        self.assertIsNone(adapter.call(op="read", id="unrelated", request_id="unknown"))
        with patch.object(control, "rpc") as observer:
            self.assertIs(adapter.call(op="release", id="bound"), False)
            observer.assert_not_called()

    def test_review_operations(self):
        with patch.object(sys, "path", [str(HERE.parent/"tests"), str(HERE.parent/"participant"),
                                        str(HERE.parent/"frappe_qualification"), *sys.path]):
            control = importlib.import_module("control")
        for fn in ("review", "apply", "correct", "status", "versions", "interrupt"):
            with self.subTest(fn=fn):
                self.assertTrue(callable(getattr(control.Installed, fn, None)), "missing review operation")
        self.assertTrue({"test_current_facts", "test_stopped_read", "test_x_missing_predecessor",
                         "test_grant_ends"} <= self.runner.CASES)

    def test_offline_read_closes_request(self):
        from unittest.mock import Mock
        with patch.object(sys, "path", [str(HERE.parent/"tests"), str(HERE.parent/"participant"),
                                        str(HERE.parent/"frappe_qualification"), *sys.path]):
            control = importlib.import_module("control")
        trial = control.Installed("test_current_facts")
        trial.p = Mock()
        trial.p.proc.poll.return_value = -15
        trial.p.api.side_effect = ConnectionRefusedError
        trial.b = Mock()
        trial.b.rpc.return_value = {"request_id": "once", "encounter_ref": "current"}
        trial.b.peer.side_effect = [True, None]
        event = dict(encounter_ref="current", delivery_id="delivered", route_id="route",
                     link_id="current", purpose="billing")
        self.assertIsNone(trial.review(0, 0, event, fault="offline"))
        trial.b.peer.assert_called_with("end_review", packet=None)

    def test_callback_coverage(self):
        with patch.object(sys, "path", [str(HERE.parent/"tests"), str(HERE.parent/"participant"),
                                        str(HERE.parent/"frappe_qualification"), *sys.path]):
            control = importlib.import_module("control")
        for fn in ("ledger", "rollback", "final", "deliver", "attempt", "direct"):
            with self.subTest(fn=fn):
                self.assertTrue(callable(getattr(control.Installed, fn, None)), "missing installed action")

    def test_stop_and_history_coverage(self):
        expected = {"test_za_stop_destination", "test_zb_stop_source",
                    "test_outage", "test_zz_historical"}
        self.assertTrue(expected <= self.runner.CASES, "missing installed stop cases")

    def test_revoke_before_handoff(self):
        with patch.object(sys, "path", [str(HERE.parent/"tests"), str(HERE.parent/"participant"),
                                        str(HERE.parent/"frappe_qualification"), *sys.path]):
            control = importlib.import_module("control")
        for side in ("source", "destination"):
            adapter = control.Adapter({"route_id": "bound"})
            adapter.pending = {"event": {"delivery_id": "one"}}
            adapter.fault = side
            decisions = []
            adapter.revoke = decisions.append
            adapter.fenced = lambda: not decisions
            with patch.object(control, "rpc", return_value=False) as send:
                self.assertIsNone(adapter.call("dispatch", "one"))
                self.assertEqual(decisions, [side])
                send.assert_not_called()

    def test_interrupted_runtime(self):
        self.assertTrue(callable(getattr(self.runner, "interruption", None)),
                        "missing independent abandonment exercise")
        for stage in ("setup", "runtime", "teardown"):
            with self.subTest(stage=stage), self.assertRaises(ValueError):
                self.runner.interruption(stage, status=0, observed=b"unapproved", elapsed=1)

    def test_interrupted_installation(self):
        stopped = []
        with patch.object(self.runner.launcher, "cleanup", side_effect=stopped.extend):
            with self.assertRaises(InterruptedError):
                with self.runner.pool() as active:
                    active["first"] = object()
                    active["second"] = object()
                    raise InterruptedError
        self.assertEqual([name for name, _ in stopped], ["second", "first"])


if __name__ == "__main__":
    unittest.main()
