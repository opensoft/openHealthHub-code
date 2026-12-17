"""Returned ownership and authenticated operator input."""
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace

from cases import Plans, seal, module, patch


class Handback(Plans):
    def setUp(self):
        super().setUp()
        self.c = module(self, "coordinator")
        self.undo = module(self, "rollback")
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        change = patch.object(self.c.service, "ROOT", self.root)
        change.start()
        self.addCleanup(change.stop)
        self.bound = self.plan()
        self.control = self.c.Transition(self.bound, self.identity, self.files,
                                         {seal.BINARY: b"prior"}, SimpleNamespace(), b"t"*32)

    def test_interrupted_return_blocks_forward(self):
        (self.root/"return-intent").write_bytes(b"interrupted")
        self.control.directory.mkdir()
        with patch.object(self.c, "now", return_value=600), \
                patch.object(self.control.log, "complete", return_value={"verified": True}), \
                patch.object(self.control, "check"), patch.object(self.c.install, "dispatch") as start:
            with self.assertRaises(seal.Refusal):
                self.control.start(self.bound["to"])
            start.assert_not_called()

    def test_return_must_be_verified(self):
        with self.assertRaises(seal.Refusal):
            self.undo.start(self.control, self.bound["from"])

    def test_return_outcome_bound_to_intent(self):
        intent = self.root/"return-intent"
        intent.write_bytes(b"current")
        status = {"generation": 2, "paused": True, "action": "coordinated"}
        self.undo.end(self.control, status)
        self.assertEqual(self.undo.completed(self.control), status)
        intent.write_bytes(b"forged")
        with self.assertRaises(seal.Refusal):
            self.undo.completed(self.control)

    def test_clients_must_observe_the_return_generation(self):
        (self.root/"return-intent").write_bytes(b"current")
        status = {"generation": 2, "paused": True, "action": "coordinated"}
        self.undo.end(self.control, status)
        with patch.object(self.c.install, "dispatch") as start, \
                patch.object(self.c, "now", return_value=600):
            with self.assertRaises(seal.Refusal):
                self.undo.start(self.control, self.bound["from"])
            start.assert_not_called()
            confirmed = self.bound["from"] | {"generation": 3}
            self.undo.start(self.control, confirmed)
            start.assert_called_once_with("start", self.control.owner, self.control.selection,
                                          self.control.prior)

    def test_old_generation_never_reuses_the_new_owner(self):
        self.assertNotEqual(self.undo.return_key(self.control),
                            self.control.owner.key)
        self.assertNotEqual(self.undo.return_key(self.control), self.control.old.key)
