"""Offline controls and the installed IP1/IP2 cases. No site arguments."""
import importlib
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))


def controller():
    with patch.object(sys, "path", [str(HERE.parent/"tests"), str(HERE.parent/"participant"),
                                    str(HERE.parent/"frappe_qualification"), *sys.path]):
        return importlib.import_module("control")


class Installation(unittest.TestCase):
    def setUp(self):
        self.assertTrue((HERE / "run.py").is_file(), "installed qualification launcher missing")
        self.runner = importlib.import_module("installed.run")

    def inventory(self):
        return [{"role": role, "app": "open_"+role, "version": "0.1.0",
                     "site": f"s{i}.localhost", "ledger": str(i), "redis": str(i),
                     "tables": 23, "network": str(i), "pid": str(i), "mount": str(i), "ipc": str(i),
                     "token": str(i), "retired": True, "digest": self.runner.PACKAGES[role],
                     "pair": str(i//2), "key": str(i//2), "link": str(i//2), "tenant": str(i//2),
                     "scope": str(i//2), "link_key": "LK"+str(i//2), "mapping_key": "MK"+str(i//2),
                     "chart_signer": "C"+str(i//2), "practice_signer": "P"+str(i//2),
                     "facts": self.runner.FACTS, "link_pin": self.runner.LINK,
                     "mapping": self.runner.MAPPING}
                for i, role in enumerate(("chart", "practice")*3)]

    def test_separate_trust_roles(self):
        for field, other, pair in (("key", "link_key", 0), ("mapping_key", "key", 2),
                                   ("chart_signer", "practice_signer", 0),
                                   ("practice_signer", "practice_signer", 2),
                                   ("chart_signer", "chart_signer", 2),
                                   ("mapping_key", "mapping_key", 2)):
            rows = self.inventory()
            rows[0][field] = rows[1][field] = rows[pair][other]
            with self.subTest(field=field, other=other), self.assertRaises(ValueError):
                self.runner.check_sites(rows)
        for field in ("chart_signer", "practice_signer", "mapping_key"):
            rows = self.inventory()
            del rows[0][field]
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.runner.check_sites(rows)

    def test_complete_only_the_selected_case(self):
        assignment = self.runner.Assignments()
        with self.assertRaises(ValueError):
            assignment.finish("test_activation")
        self.assertEqual(assignment.begin("test_activation"), 0)
        with self.assertRaises(ValueError):
            assignment.begin("test_activation")
        with self.assertRaises(ValueError):
            assignment.finish("test_zz_historical")
        assignment.finish("test_activation")
        with self.assertRaises(ValueError):
            assignment.begin("test_activation")
        self.assertEqual(assignment.begin("test_zz_historical"), 1)
        self.assertEqual(set(self.runner.ASSIGNMENTS), self.runner.CASES)

    def test_outer_output(self):
        from contextlib import redirect_stdout
        import io
        from types import SimpleNamespace
        module = importlib.import_module("installed.test_installed")
        trial = module.Installed("test_qualification")
        trial.peers = HERE
        for status, line in ((1, "Stopped at syntheticprivate 157"),
                             (0, "Verified 4 independent runs, each with 6 migrated peers, 2 tenant bindings, "
                                 "1 direct control and 1 administration site. 2 installed cases and removal."),
                             (0, "Verified 4 independent runs, each with 6 migrated peers, 2 tenant bindings, "
                                 "1 direct control and 1 administration site. 99 installed cases and removal.")):
            stub = SimpleNamespace(returncode=status, stdout=(line+"\n").encode(), stderr=b"")
            output = io.StringIO()
            with self.subTest(status=status, line=line), redirect_stdout(output):
                with patch.object(module.subprocess, "run", return_value=stub), self.assertRaises(AssertionError):
                    trial.test_qualification()
                self.assertEqual(output.getvalue(), "")

    def test_callback_must_finish(self):
        control = controller()
        adapter = control.Adapter({"route_id": "current"})
        adapter.query = {"event": {"delivery_id": "one"}, "request_id": "nonce"}
        adapter.accepted.add("one")
        def stop():
            raise RuntimeError
        adapter.before_release = stop
        with patch.object(control, "rpc", return_value={}), self.assertRaises(RuntimeError):
            adapter.call("read", "one", "nonce")
        self.assertFalse(adapter.observed)

    def test_active_tenant_evidence(self):
        self.assertIn("test_active_foreign", self.runner.CASES)

    def test_pause_before_practice_acceptance(self):
        self.assertIn("test_after_response", self.runner.CASES)
        self.assertIn("test_zc_after_observation", self.runner.CASES)

    def test_exact_inventory(self):
        rows = self.inventory()
        self.runner.check_sites(rows)
        for invalid in ([], rows[:-1], rows + rows[:1], rows[::-1]):
            with self.assertRaises(ValueError):
                self.runner.check_sites(invalid)

    def test_distinct_sites(self):
        for field in ("site", "ledger", "redis", "network", "pid", "ipc", "mount", "token"):
            with self.subTest(field=field):
                rows = self.inventory()
                rows[3][field] = rows[0][field]
                with self.assertRaises(ValueError):
                    self.runner.check_sites(rows)

    def test_distinct_relationships(self):
        for field in ("key", "link", "pair", "tenant"):
            with self.subTest(field=field):
                rows = self.inventory()
                rows[4][field] = rows[5][field] = rows[0][field]
                with self.assertRaises(ValueError):
                    self.runner.check_sites(rows)

    def test_peer_subject_mismatch(self):
        for field in ("scope", "link_key"):
            with self.subTest(field=field):
                rows = self.inventory()
                rows[1][field] = "different"
                with self.assertRaises(ValueError):
                    self.runner.check_sites(rows)

    def test_refuse_mismatch(self):
        for field, value in (("version", "0.0.0"), ("retired", 1), ("role", "practice"),
                             ("tables", 22), ("digest", "modified"), ("app", "simulator"),
                             ("key", "foreign"), ("link", "foreign"), ("facts", "1.0"),
                             ("link_pin", "other"), ("mapping", "other"), ("token", "")):
            with self.subTest(field=field):
                rows = self.inventory()
                rows[0][field] = value
                with self.assertRaises(ValueError):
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
        control = controller()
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

    def test_journal_timing(self):
        from unittest.mock import Mock
        control = controller()
        case = control.Installed("test_foreign_relationship")
        case.p = Mock(schema="pilot_"+"a"*32)
        with patch.object(control, "select", return_value="1|0") as probe:
            self.assertEqual(case.journal(), (1, 0))
            self.assertEqual(probe.call_count, 1)
            self.assertLess(probe.call_args.kwargs["timeout"], 3)
        with patch.object(control, "select", return_value="1"):
            with self.assertRaises(ValueError):
                case.journal()
        with patch.object(control.time, "monotonic", side_effect=[0, 0, 6, 6]):
            with patch.object(control, "select", return_value=case.p.schema):
                before = set()
                with self.assertRaises(TimeoutError):
                    control.new_schema(before)

    def test_preparation_before_install(self):
        self.assertTrue(hasattr(self.runner, "prepare"))
        with patch.object(self.runner, "prepare", side_effect=TimeoutError), \
             patch.object(self.runner, "inputs"), patch.object(self.runner, "verify_abandonment"), \
             patch.object(self.runner, "install") as install:
            with self.assertRaises(TimeoutError):
                self.runner.main(HERE)
            install.assert_not_called()

    def test_maintainable_boundaries(self):
        import ast
        for name, functions in (("run.py", ("handle",)), ("handoff.py", ("call",))):
            module = ast.parse((HERE/name).read_text())
            for node in ast.walk(module):
                if isinstance(node, ast.FunctionDef) and node.name in functions:
                    with self.subTest(name=name):
                        self.assertLessEqual(sum(isinstance(x, ast.If) for x in ast.walk(node)), 9)
        source = (HERE/"test_sites.py").read_text()
        calls = [node for node in ast.walk(ast.parse(source)) if isinstance(node, ast.Call)
                 and ast.unparse(node.func) == "importlib.import_module" and node.args
                 and isinstance(node.args[0], ast.Constant) and node.args[0].value == "control"]
        self.assertEqual(len(calls), 1)
        for name in ("control.py", "test_activation.py"):
            tree = ast.parse((HERE/name).read_text())
            used = {x.id for x in ast.walk(tree) if isinstance(x, ast.Name)}
            for x in tree.body:
                if isinstance(x, ast.ImportFrom) and x.module == "test_administration":
                    self.assertIn("command", used)

    def test_schema_readiness(self):
        control = controller()
        old, new = "pilot_"+"a"*32, "pilot_"+"b"*32
        self.assertTrue(hasattr(control, "new_schema"), "observer assumes immediate database readiness")
        with patch.object(control, "select", side_effect=[old, old, old+"\n"+new]):
            self.assertEqual(control.new_schema({old}), new)
        with patch.object(control, "select", return_value=old+"\n"+new):
            before = set()
            with self.assertRaises(RuntimeError):
                control.new_schema(before)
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
        self.assertLessEqual(expected, self.runner.CASES, "missing installed delivery cases")

    def test_release_needs_fresh_proof(self):
        control = controller()
        adapter = control.Adapter({"route_id": "bound"})
        self.assertIs(adapter.call(op="release", id="unrelated"), False)
        self.assertIsNone(adapter.call(op="read", id="unrelated", request_id="unknown"))
        with patch.object(control, "rpc") as observer:
            self.assertIs(adapter.call(op="release", id="bound"), False)
            observer.assert_not_called()

    def test_review_operations(self):
        control = controller()
        for fn in ("review", "apply", "correct", "status", "versions", "interrupt"):
            with self.subTest(fn=fn):
                self.assertTrue(callable(getattr(control.Installed, fn, None)), "missing review operation")
        expected = {"test_current_facts", "test_stopped_read", "test_x_missing_predecessor",
                    "test_grant_ends"}
        self.assertLessEqual(expected, self.runner.CASES)

    def test_no_restore_between_decision_and_practice(self):
        from unittest.mock import Mock
        trial = controller().Installed("test_current_facts")
        trial.b, trial.p = Mock(), Mock()
        trial.b.rpc.return_value = {"request_id": "once", "encounter_ref": "current"}
        event = {"encounter_ref": "current", "delivery_id": "delivered", "route_id": "route",
                     "link_id": "current", "purpose": "billing"}
        observed = {("hub", "item", "hash")}
        trial.rows = Mock(side_effect=[observed, observed | {("witness", "consumed", "digest")}])
        state = {"state": "active"}
        trial.observe = lambda: state.copy()
        effects = []

        def answer(*args):
            trial.b.observed = True
            return 200, {"request_id": "once", "packet": "01"}

        def handle(operation, **data):
            if operation == "disturb":
                state["state"] = "paused"
            if operation == "end_review" and data["packet"]:
                effects.append(state["state"])
            return True

        trial.p.api.side_effect = answer
        trial.b.peer.side_effect = handle
        trial.b.read_authority.return_value = True
        trial.review(0, 0, event)
        self.assertEqual(effects, ["active"])
        trial.b.peer.assert_called_once_with("end_review", packet="01")

    def test_offline_read_closes_request(self):
        from unittest.mock import Mock
        control = controller()
        trial = control.Installed("test_current_facts")
        trial.p = Mock()
        trial.p.proc.poll.return_value = -15
        trial.p.api.side_effect = ConnectionRefusedError
        trial.b = Mock()
        trial.b.rpc.return_value = {"request_id": "once", "encounter_ref": "current"}
        trial.b.peer.return_value = None
        event = {"encounter_ref": "current", "delivery_id": "delivered", "route_id": "route",
                     "link_id": "current", "purpose": "billing"}
        self.assertIsNone(trial.review(0, 0, event, fault="offline"))
        trial.b.peer.assert_called_once_with("end_review", packet=None)
        trial.b.peer.reset_mock()
        trial.b.peer.return_value = {"diagnosis_count": 1}
        with self.assertRaises(AssertionError):
            trial.review(0, 0, event, fault="offline")
        trial.b.peer.assert_called_once_with("end_review", packet=None)

    def test_callback_coverage(self):
        control = controller()
        for fn in ("ledger", "rollback", "final", "deliver", "attempt", "direct"):
            with self.subTest(fn=fn):
                self.assertTrue(callable(getattr(control.Installed, fn, None)), "missing installed action")

    def test_stop_and_history_coverage(self):
        expected = {"test_za_stop_destination", "test_zb_stop_source",
                    "test_outage", "test_zz_historical"}
        self.assertLessEqual(expected, self.runner.CASES, "missing installed stop cases")

    def test_revoke_before_handoff(self):
        control = controller()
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

    def test_complete_discovered_roster(self):
        control = controller()
        scheduled = [name for group in self.runner.RUNS for name in group]
        self.assertCountEqual(scheduled, unittest.TestLoader().getTestCaseNames(control.Installed))
        self.assertTrue(hasattr(control, "verify_roster"), "missing discovery gate")
        control.verify_roster(scheduled, self.runner.RUNS[0])
        for invalid in (scheduled[:-1], scheduled + scheduled[:1], scheduled + ["unknown"]):
            with self.subTest(), self.assertRaises(ValueError):
                control.verify_roster(invalid, self.runner.RUNS[0])

    def test_no_schedule_after_pending(self):
        terminal = {"test_x_missing_predecessor", "test_y_unproven", "test_z_no_shortcut",
                    "test_za_stop_destination", "test_zb_stop_source", "test_zc_after_observation",
                    "test_zz_historical"}
        runs = getattr(self.runner, "RUNS", [self.runner.CASES])
        complete = []
        for cases in runs:
            sealed = set()
            for case in sorted(cases):
                tenant = self.runner.ASSIGNMENTS[case]
                self.assertNotIn(tenant, sealed, "scheduler reuse after pending work")
                if case in terminal:
                    sealed.add(tenant)
                complete.append(case)
        self.assertCountEqual(complete, self.runner.CASES)

    def test_one_approved_run_per_group(self):
        from unittest.mock import Mock
        r = self.runner
        output = "Verified 4 independent runs, each with 6 migrated peers, 2 tenant bindings, " \
                 "1 direct control and 1 administration site. 18 installed cases and removal."
        prepared = Mock()
        with patch.object(r, "prepare", return_value=prepared), patch.object(r, "inputs"), \
             patch.object(r, "verify_abandonment"), patch.object(r, "install", return_value=([], [])), \
             patch.object(r, "qualify", side_effect=lambda *args: sorted(args[-1]) if
                          isinstance(args[-1], tuple) else sorted(r.CASES)) as qualify, \
             patch("builtins.print") as emit:
            r.main(HERE)
        self.assertEqual(qualify.call_count, 4)
        self.assertEqual([call.args[-1] for call in qualify.call_args_list], list(r.RUNS))
        self.assertTrue(all(call.args[-2] is prepared for call in qualify.call_args_list))
        emit.assert_called_once_with(output)

    def test_stopped_worker_diagnostic(self):
        from concurrent.futures import Future
        from unittest.mock import Mock
        import queue
        modules = {key: Mock() for key in ("frappe", "frappe.app", "fixture", "requests",
                                           "werkzeug", "werkzeug.serving")}
        modules["werkzeug.serving"].WSGIRequestHandler = object
        with patch.dict(sys.modules, modules):
            endpoint = importlib.import_module("siteio").Endpoint
            worker = Mock(future=None)
            worker.route = Mock()
            worker.route.get.side_effect = queue.Empty()
            stopped = Future()
            stopped.set_exception(InterruptedError())
            worker.work.submit.return_value = stopped
            with self.assertRaises(InterruptedError):
                endpoint.start(worker, lambda: None)

    def test_interrupted_runtime(self):
        self.assertTrue(callable(getattr(self.runner, "interruption", None)),
                        "missing independent abandonment exercise")
        for stage in ("setup", "runtime", "teardown"):
            with self.subTest(stage=stage), self.assertRaises(ValueError):
                self.runner.interruption(stage, status=0, observed=b"unapproved", elapsed=1)

    def test_interrupted_installation(self):
        stopped = []
        with patch.object(self.runner.launcher, "cleanup", side_effect=stopped.extend):
            first, second = object(), object()
            with self.assertRaises(InterruptedError):
                with self.runner.pool() as active:
                    active["first"] = first
                    active["second"] = second
                    raise InterruptedError
        self.assertEqual([name for name, _ in stopped], ["second", "first"])


if __name__ == "__main__":
    unittest.main()
