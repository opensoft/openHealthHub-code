"""Installed qualification requirements. No peer secrets available to public CI."""
import importlib.util
from pathlib import Path
import unittest

from cases import Plans, module, patch, seal


class Acceptance(Plans):
    def setUp(self):
        super().setUp()
        self.check = module(self, "rehearsal")

    def test_independent_work_inventory(self):
        row = {"jobs": 4, "receipts": 1, "consumed": 1, "queued": 1, "uncertain": 1, "held": 1,
               "revoked": True, "attempts": [1, 1, 0, 0], "migrated": True}
        self.check.population(row)
        for name in row:
            with self.subTest(field=name), self.assertRaises(AssertionError):
                self.check.population(row | {name: None})

    def test_scope(self):
        self.assertEqual(self.check.RUNS, (("revoked", "revoked"), ("compatible", "coordinated")))
        self.assertEqual(self.check.STAGES, ("prepare", "drain", "checkpoint", "migrate",
                                             "activate", "verify", "handback"))

    def test_count_distinct(self):
        report = {"receipts": 1, "accepted": 1, "outbound": 3, "billing": 0, "batches": 0}
        self.check.ledger(report, 1, 3)
        for key in report:
            with self.assertRaises(AssertionError):
                self.check.ledger(report | {key: report[key]+1}, 1, 3)

    def test_required_entry(self):
        location = Path(__file__).with_name("qualify.py")
        self.assertTrue(location.is_file())
        name = "private_qualification"
        spec = importlib.util.spec_from_file_location(name, location)
        script = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(script)
        with self.assertRaises(SystemExit):
            script.main([])

    def test_both_peers_are_needed(self):
        observed = {"receipts": {"a": "one"}, "reads": ["1"]}
        record = self.check.reconcile(observed, {"a": "one"}, ["1"])
        self.assertEqual(record["source"], record["practice"])
        self.assertEqual((record["requests"], record["receipts"]), (1, 1))
        for response in ({}, {"a": "two"}, {"b": "one"}):
            with self.assertRaises(AssertionError):
                self.check.reconcile(observed, response, ["1"])
        with self.assertRaises(AssertionError):
            self.check.reconcile(observed, {"a": "one"}, [])

    def test_earlier_reader(self):
        self.check.compare_reports(self.facts, self.facts)
        for key in self.facts:
            with self.assertRaises(AssertionError):
                self.check.compare_reports(self.facts, self.facts | {key: None})

    def test_health_is_measured_before_a_return_vote(self):
        self.assertTrue(hasattr(self.check, "failed_health"), "assumed health failure")
        console = module(self, "console13").Console.__new__(module(self, "console13").Console)
        console.plan = self.plan()
        console.target = unittest.mock.Mock()
        console.target.quiet.return_value = True
        console.target.snapshot.return_value = {}
        with patch.object(console, "command") as call:
            for unproven in ({"error": "hold"}, {"error": "recovery"}, {"state": "ready"}):
                call.return_value = unproven
                with self.assertRaises(AssertionError):
                    self.check.failed_health(console)
            call.return_value = {"error": "generation"}
            self.assertEqual(self.check.failed_health(console), "failed")
            call.assert_called_with("health", console.plan["to"] | {"generation": 1}, refuse=True)
            console.target.quiet.return_value = False
            with self.assertRaises(AssertionError):
                self.check.failed_health(console)

    def test_every_component_is_checked_on_the_running_target(self):
        installed = module(self, "installed_check")
        self.assertTrue(hasattr(installed, "mixed"), "missing installed version checks")
        self.assertEqual(set(installed.mixed(self.facts)), set(self.facts))
        for name, report in installed.mixed(self.facts).items():
            self.assertNotEqual(self.facts[name], report[name])
            self.assertEqual(report | {name: self.facts[name]}, self.facts)

    def test_every_commitment_gets_duplicate_checks(self):
        path = self.check.Work.__new__(self.check.Work)
        self.assertTrue(hasattr(path, "check_deliveries"))
        path.settled = [{"event": {"delivery_id": value}} for value in (1, 2)]
        path.admit = lambda task: "known"
        path.call = lambda actor, op, delivery: {"result": "denied" if delivery == 1 else "ok"}
        with self.assertRaises(AssertionError):
            path.check_deliveries()

    def test_plan_compares_independent_admin_observation(self):
        self.assertTrue(hasattr(self.check, "actual_inventory"))
        previous = self.facts["administration"]
        wrong = ["0.1.0", "15.99.0"]
        self.facts["administration"] = wrong
        with self.assertRaises(seal.Refusal):
            self.plan()
        self.assertNotEqual(previous, wrong)

    def test_prior_contract_versions_and_pins_are_checked_separately(self):
        from types import SimpleNamespace
        machine = SimpleNamespace(identity=self.target, inventory=lambda: True, plan={"version": 1},
                                  files={seal.ADMIN+"__init__.py": b'__version__ = "0.1.0"'},
                                  view=lambda code: [self.facts["service"], "15.20"])
        versions = {"facts": "2.0", "link": "1.0", "profile": "openchart-billing-v1"}
        machine.metadata = {"contracts": self.facts["contracts"] | versions,
                            "inputs": {"frappe": "15.128.0"}}
        report = self.check.actual_inventory(machine, 1)
        self.assertEqual(report["contracts"], self.facts["contracts"])
        machine.metadata["contracts"]["link"] = "0.9"
        with self.assertRaises(AssertionError):
            self.check.actual_inventory(machine, 1)

    def test_independent_targets_share_no_transition_time_budget(self):
        from types import SimpleNamespace
        from threading import Barrier
        installed = module(self, "installed_check")
        self.assertTrue(hasattr(installed, "transitions"))
        paths = [SimpleNamespace(operator=SimpleNamespace(identity=k)) for k in ("one", "two")]
        both = Barrier(2)
        def paused(path, delta, case, approval):
            both.wait(timeout=2)
            return path.operator.identity
        with patch.object(self.check, "upgrade", side_effect=paused):
            results = installed.transitions(paths, self.check.RUNS[1], None, {})
            self.assertEqual(results, ["one", "two"])
            with self.assertRaises(AssertionError):
                installed.transitions(paths[:1]*2, self.check.RUNS[1], None, {})
