"""Exercise the installed transition controller and the startup boundary."""
from tempfile import TemporaryDirectory
from pathlib import Path
from types import SimpleNamespace

from cases import Plans, module, patch, seal


class Controller(Plans):
    def setUp(self):
        super().setUp()
        self.mod = module(self, "coordinator")
        self.assertTrue(hasattr(self.mod, "Transition"), "missing transition implementation")
        self.home = TemporaryDirectory()
        self.addCleanup(self.home.cleanup)
        self.root = Path(self.home.name)
        self.lookup = patch.object(self.mod.service, "ROOT", self.root)
        self.lookup.start()
        self.addCleanup(self.lookup.stop)
        self.move = self.plan()
        self.control = self.mod.Transition(self.move, self.identity, self.files,
                                          {seal.BINARY: b"prior"}, SimpleNamespace(), b"z"*32)

    def test_refuse_rebinding_before_storage(self):
        selection = SimpleNamespace()
        with self.assertRaises(seal.Refusal):
            self.mod.Transition(self.move | {"identity": self.target}, self.identity,
                                self.files, {}, selection, b"a"*32)
        self.assertFalse(list(self.root.iterdir()))

    def test_premature_traffic_before_files(self):
        with self.assertRaises(seal.Refusal):
            self.control.start(self.facts)
        self.assertFalse(list(self.root.iterdir()))

    def test_incompatible_reports_do_not_touch_storage(self):
        with self.assertRaises(seal.Refusal):
            self.control.drive("advance", self.move["to"] | {"generation": 3})
        self.assertFalse(list(self.root.iterdir()))

    def test_invalid_action(self):
        with self.assertRaises(seal.Refusal):
            self.control.apply("custom", {})
        self.assertFalse(list(self.root.iterdir()))

    def test_no_skipping_a_checkpoint(self):
        with patch.object(self.control, "check") as check, \
                patch.object(self.control, "inspect") as inspect:
            with self.assertRaises(seal.Refusal):
                self.control.apply("migrate", {})
            inspect.assert_not_called()
            check.assert_not_called()

    def test_defend_the_activation(self):
        with patch.object(self.control, "check"), \
                patch.object(self.mod.migration, "switch") as switch:
            with self.assertRaises(seal.Refusal):
                self.control.apply("activate", {"after": {"migrated": False}})
            switch.assert_not_called()

    def test_checkpoint_rechecks_the_ledger(self):
        data = {"before": {"generation": 1, "revision": 23, "expires": 239000, "jobs": 4, "decisions": 23,
                           "checkpoint": self.evidence["checkpoint"], "migrated": False}}
        with patch.object(self.control, "check"), \
                patch.object(self.control, "inspect", return_value=data["before"] | {"jobs": 5}):
            with self.assertRaises(seal.Refusal):
                self.control.apply("checkpoint", data)

    def test_verify_before_traffic(self):
        with patch.object(self.control, "check"):
            with self.assertRaises(seal.Refusal):
                self.control.apply("handback", {})

    def test_report_omission(self):
        for name in self.facts:
            reports = self.facts.copy()
            del reports[name]
            with self.subTest(component=name), self.assertRaises(seal.Refusal):
                self.control.start(reports)
        self.assertFalse(list(self.root.iterdir()))

    def test_verified_owner_can_restart_after_clean_shutdown(self):
        self.control.directory.mkdir()
        with patch.object(self.mod, "now", return_value=700), \
                patch.object(self.control.log, "complete", return_value={"verified": True, "ready": True}) as verified, \
                patch.object(self.control.log, "current", return_value=(21, {"data": {"verified": True, "ready": True}}, "a"*64)), \
                patch.object(self.control, "check"), patch.object(self.mod.session, "start") as launch:
            launch.side_effect = lambda c, f, r, activate: activate() if activate else None
            self.control.start(self.move["to"])
            verified.side_effect = seal.Refusal("outdated inventory")
            self.control.start(self.move["to"])
            self.assertEqual(launch.call_count, 2)
            with self.assertRaises(seal.Refusal):
                self.control.start(self.move["from"])
            self.assertEqual(launch.call_count, 2)

    def test_forged_handoff_cannot_replace_fresh_verification(self):
        (self.root/"activated").write_bytes(b"forged")
        self.control.directory.mkdir()
        with patch.object(self.mod, "now", return_value=700), \
                patch.object(self.control.log, "complete", return_value={"verified": True, "ready": True}), \
                patch.object(self.control.log, "current", return_value=(21, {"data": {"verified": True, "ready": True}}, "a"*64)), \
                patch.object(self.control, "check"), patch.object(self.mod.session, "start") as launch:
            with self.assertRaises(seal.Refusal):
                self.control.start(self.move["to"])
            launch.assert_not_called()

    def test_impossible_component_fails_before_disk_scan(self):
        with patch.object(self.control.old, "inspect", side_effect=seal.Refusal("scan")) as inspect:
            with self.assertRaises(seal.Refusal):
                self.control.preflight(self.move["to"])
            inspect.assert_not_called()

    def test_database_report_after_migration(self):
        self.assertTrue(hasattr(self.mod, "expected_report"))
        expected = self.facts | {"database": self.move["to"]["database"]}
        for count in range(21):
            report = self.facts if count < 11 else expected if count < 14 else self.move["to"]
            self.assertEqual(self.mod.expected_report(self.move, count), report)

    def test_no_handoff_before_actual_process_check(self):
        with patch.object(self.control, "check"):
            with self.assertRaises(seal.Refusal):
                self.control.apply("handback", {"verified": True})

    def test_proof_must_cover_the_workload_before_claim(self):
        measured = {k: self.evidence[k] for k in ("owner", "cluster", "checkpoint", "witness")}
        with patch.object(self.control.old, "inspect", return_value="installed"), \
                patch.object(self.mod, "observed_store", return_value=measured), \
                patch.object(self.mod, "now", return_value=500), \
                patch.object(self.mod.migration, "offline", return_value=self.evidence |
                             {"migrated": False, "jobs": 2}, create=True):
            with self.assertRaises(seal.Refusal):
                self.control.preflight(self.facts)

    def test_first_intent_sets_the_legacy_fence(self):
        self.assertTrue(hasattr(self.control, "reserve"))
        with patch.object(self.control, "preflight"), patch.object(self.control, "claim") as claim:
            self.control.reserve(self.facts)
            claim.assert_called_once()
            self.assertTrue(self.control.directory.is_dir())

    def test_actual_service_gate_checks_the_activated_executable(self):
        self.assertTrue(hasattr(self.mod.migration, "runtime"))
        with self.assertRaises(seal.Refusal):
            self.mod.migration.runtime({"path": "hub"}, {}, b"old", b"new")

    def test_reconciliation_rejects_an_absent_marker(self):
        self.assertTrue(hasattr(self.control, "reconcile"))
        with patch.object(self.control, "inspect", return_value={"migrated": False}) as inspect, \
                patch.object(self.control, "check"):
            with self.assertRaises(seal.Refusal):
                self.control.reconcile("migrate", {"before": {}, "sealed": True})
            inspect.assert_called_once_with(False)
