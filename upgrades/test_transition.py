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
        with self.assertRaises(seal.Refusal):
            self.mod.Transition(self.move | {"identity": self.target}, self.identity,
                                self.files, {}, SimpleNamespace(), b"a"*32)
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
        data = {"before": dict(generation=1, revision=23, expires=239000, jobs=4, decisions=23,
                               checkpoint=self.evidence["checkpoint"], migrated=False)}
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
                patch.object(self.control.log, "complete", return_value={"verified": True}) as verified, \
                patch.object(self.control.log, "current", return_value=(21, {"data": {"verified": True}}, "a"*64)), \
                patch.object(self.control, "check"), patch.object(self.mod.install, "dispatch") as launch:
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
                patch.object(self.control.log, "complete", return_value={"verified": True}), \
                patch.object(self.control.log, "current", return_value=(21, {"data": {"verified": True}}, "a"*64)), \
                patch.object(self.control, "check"), patch.object(self.mod.install, "dispatch") as launch:
            with self.assertRaises(seal.Refusal):
                self.control.start(self.move["to"])
            launch.assert_not_called()
