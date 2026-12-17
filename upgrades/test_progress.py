"""Kill and reopen the coordinator at each durable boundary."""
from pathlib import Path
import os
import tempfile
from cases import Plans, module, seal

STEPS = ("prepare", "drain", "checkpoint", "migrate", "activate", "verify", "handback")


class Store(Plans):
    def setUp(self):
        super().setUp()
        self.test_folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.test_folder.cleanup)
        self.folder = Path(self.test_folder.name)
        self.key = os.urandom(32)
        self.change = self.plan()
        self.p = module(self, "progress")
        self.effects = []
        self.stamp = None

    def reopen(self):
        return self.p.Progress(self.folder, self.key, self.change)

    def observe(self):
        return seal.digest_of(seal.encode(self.effects))

    def effect(self, action, data):
        self.effects.append(action)
        return data | {"jobs": 4}

    def advance(self):
        result = self.reopen().advance(self.observe, self.effect)
        self.stamp = result["stamp"]
        return result

    def test_all_boundaries(self):
        for step in STEPS:
            before = self.observe()
            for phase in ("intent", "applied", "verified"):
                with self.subTest(step=step, phase=phase):
                    status = self.advance()
                    self.assertEqual((status["action"], status["phase"]), (step, phase))
                    self.assertEqual(status["complete"], step == "handback" and phase == "verified")
                    self.assertEqual(self.effects.count(step), int(phase != "intent"))
                    self.assertEqual(before == self.observe(), phase == "intent")
        self.assertEqual(self.effects, list(STEPS))
        self.assertEqual(status, self.advance())
        self.assertEqual(len(self.effects), len(STEPS))

    def test_wrong_key_and_plan_never_overwrite(self):
        self.advance()
        snapshot = self.snapshot()
        for key, plan in ((os.urandom(32), self.change), (self.key, self.change | {"to": {}})):
            record = self.p.Progress(self.folder, key, plan)
            with self.assertRaises(seal.Refusal):
                record.advance(self.observe, self.effect)
            self.assertEqual(snapshot, self.snapshot())
            self.assertFalse(self.effects)

    def snapshot(self):
        return {p.name: p.read_bytes() for p in self.folder.iterdir()}

    def test_unknown_effect_retains_intent(self):
        self.advance()
        self.effects.append("foreign")
        self.refused()

    def refused(self):
        before = self.snapshot()
        with self.assertRaises(seal.Refusal):
            self.advance()
        self.assertEqual(before, self.snapshot())

    def test_tampering_and_loss_block_advancement(self):
        self.advance()
        self.advance()
        self.advance()
        for file in self.folder.iterdir():
            original = file.read_bytes()
            file.write_bytes(original[:-1]+b"!")
            self.refused()
            file.write_bytes(original)
        first = min(self.folder.iterdir())
        first.unlink()
        self.refused()

    def test_unauthenticated_stage_rejected(self):
        (self.folder/"unrelated").write_text("private")
        self.refused()

    def test_partial_confirmation(self):
        for _ in range(11):
            self.advance()
        self.assertEqual(self.effects[-1], "migrate")
        self.effects.append("unexpected")
        self.refused()
        self.assertEqual(self.effects.count("migrate"), 1)

    def test_owner_before_handback(self):
        store = self.reopen()
        with self.assertRaises(seal.Refusal):
            store.complete(self.observe)
        for _ in range(21):
            self.advance()
        self.assertEqual(self.reopen().complete(self.observe)["jobs"], 4)
        self.effects.append("other")
        store = self.reopen()
        with self.assertRaises(seal.Refusal):
            store.complete(self.observe)

    def test_packet_replay_does_not_continue_after_a_lost_reply(self):
        p = self.reopen()
        self.assertTrue(hasattr(p, "repeat"), "no operation identity")
        first = self.advance()
        self.assertEqual(self.reopen().repeat(p.anchor), first)
        self.assertEqual(self.effects, [])
        self.advance()
        store = self.reopen()
        with self.assertRaises(seal.Refusal):
            store.repeat(p.anchor)
        self.assertEqual(self.effects, ["prepare"])

    def test_reopen_completed_effect_without_repeating_it(self):
        for _ in range(10):
            self.advance()
        self.effects.append("migrate")
        def reconcile(action, data):
            self.assertEqual(action, "migrate")
            return data | {"retained": True}
        log = self.reopen()
        self.assertTrue(hasattr(log, "repeat"), "missing bounded reconciliation")
        receipt = log.advance(self.observe, self.effect, reconcile)
        self.assertEqual(receipt["phase"], "applied")
        self.assertEqual(self.effects.count("migrate"), 1)
