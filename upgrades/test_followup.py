"""Interrupted ownership and recovery evidence on the reviewed PR."""
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import Mock

from cases import Plans, module, patch, seal


class FollowUp(Plans):
    def setUp(self):
        super().setUp()
        self.c = module(self, "coordinator")
        self.install = self.c.install
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.home = self.root/"exchange"
        self.home.mkdir(mode=0o700)
        for mod, key, value in ((self.c.service, "ROOT", self.root), (self.install, "HOME", self.home),
                                (self.c, "now", lambda: 600)):
            active = patch.object(mod, key, value)
            active.start()
            self.addCleanup(active.stop)
        self.resources = {"previous": None, "inventory": "ac"*32}
        self.key = b"x"*32
        self.old = self.install.Ownership(self.key)
        self.raw = self.old.encode("installed", self.resources)
        self.evidence["owner"] = seal.digest_of(self.raw)
        (self.home/self.install.RECORD).write_bytes(self.raw)
        self.change = self.plan()
        self.owner = self.reopen()
        self.latest = self.c.rebind(self.old, self.owner.owner.key, self.raw)

    def reopen(self):
        return self.c.Transition(self.change, self.identity, self.files, {}, None, self.key)

    def simulate_reservation(self, staged):
        if staged:
            self.c.progress.persist(self.home/self.install.PENDING, self.latest)
        else:
            (self.home/self.install.RECORD).write_bytes(self.latest)
        with patch.object(self.install.Ownership, "resources", return_value={"inventory": "ac"*32}), \
                patch.object(self.install, "intact"), patch.object(self.install, "owned"), \
                patch.object(self.install, "private_store"), \
                patch.object(self.c.Transition, "check", return_value={}), \
                patch.object(self.c.Transition, "measure", return_value="ab"*32), \
                patch.object(self.c.Transition, "claim") as claim:
            owner = self.reopen()
            wrong = self.change | {"identity": "bc"*32}
            rival = self.c.Transition(wrong, self.identity, self.files, {}, None, self.key)
            with self.assertRaises(seal.Refusal):
                rival.reserve(self.facts)
            result = owner.drive("advance", self.facts, owner.log.anchor)
            self.assertEqual(result["phase"], "intent")
            claim.assert_not_called()
            self.assertEqual((self.home/self.install.RECORD).read_bytes(), self.latest)
            self.assertFalse((self.home/self.install.PENDING).exists())

    def test_committed_rekey_before_directory(self):
        self.simulate_reservation(False)

    def test_staged_rekey_before_directory(self):
        self.simulate_reservation(True)

    def test_post_effect_report_requires_observed_change(self):
        self.owner.directory.mkdir()
        for stage in (10, 13):
            prior = {"measured": "before", "phase": "intent"}
            newer = self.c.expected_report(self.change, stage+1)
            with patch.object(self.owner.log, "current", return_value=(stage, prior, "latest")), \
                    patch.object(self.owner, "measure", return_value="before") as measure, \
                    patch.object(self.owner.log, "advance") as apply:
                with self.assertRaises(seal.Refusal):
                    self.owner.drive("advance", newer, "latest")
                apply.assert_not_called()
                measure.return_value = "changed"
                self.owner.drive("advance", newer, "latest")
                apply.assert_called_once()

    def test_no_previous_lease_in_stale_session(self):
        service = self.c.service
        api = self.c.session
        ready = {"result": "ok", "lease": {"token": "sensitive"}, "delay": 117,
                 "revision": 42, "challenge": "same"}
        self.owner.selection = SimpleNamespace(boot={"secret": [5]*32})
        proc = Mock()
        with patch.object(service, "relations"), patch.object(service, "overflow_map"), \
                patch.object(service, "witness", return_value="w"), patch.object(seal, "emit") as emit, \
                patch.object(api.sys, "stdin", SimpleNamespace(buffer=BytesIO(b"{}\n"))):
            api.serve(self.owner, proc, ready, {"witness": "w"}, 2)
            proc.stdin.write.assert_not_called()
            reply, = emit.call_args.args
            self.assertEqual(reply["result"], "denied")
            self.assertEqual(reply["revision"], 42)
            self.assertEqual(reply["challenge"], "same")
            self.assertIsNone(reply.get("lease"))
            self.assertFalse(reply.get("delay"))

    def test_budget_after_inventory_scan(self):
        self.owner.directory.mkdir()
        result = {"verified": True, "ready": True}
        with patch.object(self.owner.log, "complete", return_value=result), \
                patch.object(self.c, "now", side_effect=[600, 250000]):
            with self.assertRaises(seal.Refusal):
                self.owner.health(self.change["to"])

    def test_no_retired_process(self):
        row = {k: 3 for k in ("revision", "decisions", "jobs", "receipts", "held",
                             "consumed", "generation", "expires")}
        with self.assertRaises(seal.Refusal):
            self.c.migration.runtime(row | {"path": "paused", "retired": True}, row, "a", "a")

    def test_no_exhausted_plan(self):
        self.evidence.update(decisions=63, revision=63)
        with self.assertRaises(seal.Refusal):
            self.plan()

    def test_capacity_and_disposition(self):
        self.assertTrue(hasattr(self.p, "returns"))
        row = {"decisions": 24, "held": 0, "queued": 0, "revoked": False, "uncertain": 0}
        self.assertEqual(self.p.returns(row), ["compatible", "hold"])
        self.assertEqual(self.p.returns(row | {"uncertain": 1}), ["coordinated", "hold"])
        for field in ({"held": 1}, {"revoked": True}, {"queued": 1}, {"uncertain": 2}):
            self.assertEqual(self.p.returns(row | field), ["hold"])

    def test_document_reopening_and_unsupported_versions(self):
        guide = Path(__file__).with_name("operator.md").read_text()
        self.assertIn("last acknowledged stamp", guide)
        self.assertIn("incompatible version requires a hold", guide)
        self.assertTrue(hasattr(module(self, "console13").Console, "reopen"))

    def test_independent_identity_can_never_be_just_a_count(self):
        api = module(self, "rehearsal")
        first = api.reconcile({"receipts": {"a": "ok"}, "reads": ["r"]}, {"a": "ok"}, ["r"])
        second = api.reconcile({"receipts": {"b": "ok"}, "reads": ["q"]}, {"b": "ok"}, ["q"])
        for field in ("messages", "reads"):
            self.assertIn(field, first)
            self.assertNotEqual(first[field], second[field])

    def test_earlier_can_return_after_pretraffic_failure(self):
        self.assertTrue(hasattr(self.owner, "failure"))
        self.assertTrue(hasattr(self.owner, "rollback_record"))
        self.owner.directory.mkdir()
        after = {"marker": "seen"}
        last = {"ready": True, "verified": True, "after": after}
        with patch.object(self.owner.log, "current", return_value=(21, {"data": last}, "a"*64)), \
                patch.object(self.owner, "measure", return_value="b"*64) as measure:
            self.owner.failure(after)
            self.assertEqual(self.owner.rollback_record(), last)
            with self.assertRaises(seal.Refusal):
                self.owner.start(self.change["to"])
            measure.return_value = "c"*64
            with self.assertRaises(seal.Refusal):
                self.owner.rollback_record()

    def test_recheck_first_start_failure_before_marking_it(self):
        api = self.c.session
        self.assertTrue(hasattr(api, "failed_probe"))
        row = {"generation": 1, "messages": "a"*64}
        with patch.object(self.c.migration, "inspect", return_value=row | {"generation": 2}):
            with self.assertRaises(seal.Refusal):
                api.failed_probe(self.owner, row)
        with patch.object(self.c.migration, "inspect", return_value=row):
            api.failed_probe(self.owner, row)


    def test_failed_first_launch_limits_recovery_to_unchanged_paused_work(self):
        api = self.c.session
        service = self.c.service
        row = {"jobs": 1}
        gate = Mock()
        self.owner.selection = object()
        self.owner.log.current = Mock(return_value=(21, {"data": {"after": row}}, "a"*64))
        with patch.object(self.owner.owner, "inspect", return_value=self.install.INSTALLED), \
                patch.object(self.owner.owner, "publish") as publication, \
                patch.object(self.install, "regular", return_value=b"marker"), \
                patch.object(self.install, "database_layout"), patch.object(self.install, "intact"), \
                patch.object(self.install, "owned"), patch.object(self.install, "confirm_layout"), \
                patch.object(self.install, "private_store", return_value={}), \
                patch.object(service, "database"), patch.object(service, "service", side_effect=seal.Refusal("service")), \
                patch.object(self.c.migration, "inspect", return_value=row) as check, \
                patch.object(self.owner, "failure") as failure, patch.object(api, "serve") as serve:
            with self.assertRaises(seal.Refusal):
                api.start(self.owner, self.files, self.change["to"], gate)
            failure.assert_called_once_with(row)
            publication.assert_called_once()
            failure.reset_mock()
            check.return_value = row | {"jobs": 2}
            with self.assertRaises(seal.Refusal):
                api.start(self.owner, self.files, self.change["to"], gate)
            failure.assert_not_called()
            gate.assert_not_called()
            serve.assert_not_called()
