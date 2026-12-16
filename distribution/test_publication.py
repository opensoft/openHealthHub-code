"""Stopped inventory and interruption tests on a private synthetic directory."""
from pathlib import Path
import secrets
import tempfile
import unittest
from unittest.mock import MagicMock, patch

import install
import seal
import service

RELEASE_FILES = {seal.BINARY: b"synthetic", "adapters/sample": b"adapter"}


class Publication(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.home = self.root/"exchange"
        self.enterContext(patch.object(install, "HOME", self.home))
        self.enterContext(patch.object(service, "ROOT", self.root))
        self.owner = install.Ownership(secrets.token_bytes(32))
        self.home.mkdir(mode=0o700)

    def advance(self, action):
        with patch.object(install, "report"):
            install.dispatch(action, self.owner, None, RELEASE_FILES)

    def pending(self, phase, inventory=None):
        with patch.object(Path, "replace", side_effect=InterruptedError), \
                self.assertRaises(InterruptedError):
            self.owner.publish(phase, inventory)
        self.assertTrue((self.home/"owner.next").is_file())

    def stage(self):
        self.owner.publish("reserved")
        install.store_members(RELEASE_FILES)
        self.owner.publish("staged")

    def initialized(self):
        self.stage()
        self.populate()
        self.owner.publish("initialized")

    def populate(self):
        for subdir in install.RESOURCE:
            (self.home/subdir).mkdir(mode=0o700)
        data = self.home/"data"
        (data/"global").mkdir()
        (data/"global/pg_control").write_bytes(secrets.token_bytes(8192))
        (data/"base").mkdir()
        for name in install.PROTECTED:
            (data/name).write_bytes(b"configuration")
        (self.home/"journal/witness").write_bytes(b"state")
        (self.home/"journal/witness").chmod(0o600)

    def test_master_directory_modes(self):
        self.initialized()
        for folder in (*install.RESOURCE, "release"):
            directory = self.home/folder
            with self.subTest(folder=folder):
                directory.chmod(0o755)
                try:
                    with self.assertRaises(seal.Refusal):
                        self.owner.inspect(RELEASE_FILES)
                finally:
                    directory.chmod(0o700)

    def test_recheck_after_staged_acknowledgement(self):
        self.owner.publish("reserved")

        def change(_):
            (self.home/"release"/seal.BINARY).chmod(0o600)

        with patch.object(install, "acknowledge", side_effect=change), \
                patch.object(install, "initialize", side_effect=AssertionError("too late")), \
                self.assertRaises(seal.Refusal):
            self.advance("walk")

    def test_recheck_after_initialized_acknowledgement(self):
        self.stage()
        with patch.object(install, "initialize", side_effect=lambda _: self.populate()), \
                patch.object(install, "acknowledge", side_effect=lambda _: (self.home/"data/base").rmdir()), \
                patch.object(service, "database", side_effect=AssertionError("too late")), \
                self.assertRaises(seal.Refusal):
            self.advance("walk")

    def altered_session(self, relative):
        self.initialized()
        self.owner.publish("installed")
        previous = (self.home/"owner").read_bytes()
        path = self.home/relative
        with patch.object(service, "supervise", side_effect=lambda *_: path.write_bytes(b"foreign")), \
                self.assertRaises(seal.Refusal):
            self.advance("start")
        self.assertEqual((self.home/"owner").read_bytes(), previous)
        self.assertEqual(path.read_bytes(), b"foreign")
        with self.assertRaises(seal.Refusal):
            self.advance("remove")
        self.assertEqual(path.read_bytes(), b"foreign")

    def test_restore_needs_same_server_relations(self):
        self.assertTrue(hasattr(service, "changed_relations"))
        before = {oid: {f"base/5/{oid}": 8192} for oid in range(20, 24)}
        after = {oid: {f"base/5/{oid+10}": 8192} for oid in range(20, 24)}
        with self.assertRaises(seal.Refusal):
            service.changed_relations(before, after, False)
        forged = dict(after)
        forged[30] = forged.pop(20)
        with self.assertRaises(seal.Refusal):
            service.changed_relations(before, forged, True)
        replaced = service.changed_relations(before, after, True)
        self.assertEqual(len(replaced.removed), 4)
        self.assertEqual(len(replaced.created), 4)

    def test_server_inventory_shape(self):
        self.assertTrue(hasattr(service, "relations"))
        rows = [f"{key}|base/5/{key}|8192|0|0" for key in range(20, 24)]
        for data in (rows[:3], rows[:-1]+rows[:1], rows[:-1]+["23|../other|8192|0|0"],
                     rows[:-1]+["23|base/5/20|8192|0|0"], rows[:-1]+["23|base/5/23|77|0|0"]):
            value = "\n".join(data).encode()
            with patch.object(service, "checked", return_value=value), self.assertRaises(seal.Refusal):
                service.relations()

    def test_running_database_can_add_confirmed_map(self):
        self.stage()
        self.populate()
        path = self.home/"data/base/5"
        path.mkdir()
        self.owner.publish("installed")

        def generate(*_):
            item = path/"16389_fsm"
            item.write_bytes(bytes(24576))
            item.chmod(0o600)
            return {"base/5/16389_fsm": 24576}

        with patch.object(service, "supervise", side_effect=generate):
            self.advance("start")
        self.assertEqual(self.owner.inspect(RELEASE_FILES), "installed")
        (path/"16389_fsm").unlink()
        with self.assertRaises(seal.Refusal):
            self.owner.inspect(RELEASE_FILES)

    def test_unconfirmed_map_size_or_name(self):
        self.stage()
        self.populate()
        path = self.home/"data/base/5"
        path.mkdir()
        self.owner.publish("installed")
        item = path/"16389_fsm"

        def generate(*_):
            item.write_bytes(bytes(24576))
            item.chmod(0o600)
            return observed

        for observed in ({}, {"base/5/16389_fsm": 8192}, {"base/5/16400_fsm": 24576}):
            with patch.object(service, "supervise", side_effect=generate), self.assertRaises(seal.Refusal):
                self.advance("start")
            item.unlink()

    def test_server_report_is_bounded(self):
        self.assertTrue(hasattr(service, "overflow_map"))
        for row in (b"../file|8192", b"base/5/16389|100", b"base/5/16389|8192\nextra",
                    b"base/5/16389|-8192", b"base/5/16389|1073741824"):
            with patch.object(service, "checked", return_value=row), self.assertRaises(seal.Refusal):
                service.overflow_map()
        with patch.object(service, "checked", return_value=b"base/5/16389|24576\n"):
            self.assertEqual(service.overflow_map(), {"base/5/16389_fsm": 24576})

    def test_unauthenticated_witness_change(self):
        self.altered_session("journal/witness")

    def test_copy_evidence_from_successful_operations_only(self):
        self.assertTrue(hasattr(service, "track_copies"))
        observed = {"witness": "old"}
        for operation in ("backup", "restore"):
            command = seal.encode({"command": {"op": operation}}).decode()
            line = seal.encode({"payload": command})
            service.track_copies(observed, line, {"result": "denied"})
            self.assertNotIn("checkpoint" if operation == "backup" else "restored", observed)
            service.track_copies(observed, line, {"result": "ok"})
            observed["witness"] = "new"
        self.assertEqual(observed["checkpoint"], "old")
        self.assertEqual(observed["restored"], "old")

    def test_refuse_during_removal_handoff(self):
        self.initialized()
        phase = self.owner.inspect(RELEASE_FILES)
        foreign = self.home/"data/base/other"
        foreign.write_bytes(b"protected")
        with self.assertRaises(seal.Refusal):
            install.remove(self.owner, phase, RELEASE_FILES, False)
        self.assertTrue(foreign.exists())

    def test_refuse_change_at_disabled_reopen(self):
        self.initialized()
        foreign = self.home/"data/base/other"
        database = MagicMock()
        database.__enter__.side_effect = lambda: foreign.write_bytes(b"protected")
        process = MagicMock()
        process.__enter__.return_value = (None, {})
        with patch.object(service, "database", return_value=database), \
                patch.object(service, "service", return_value=process), patch.object(service, "disabled"), \
                self.assertRaises(seal.Refusal):
            self.advance("apply")
        self.assertTrue(foreign.is_file())

    def test_journal_mode_during_session(self):
        self.initialized()
        self.owner.publish("installed")
        witness = self.home/"journal/witness"
        marker = (self.home/"owner").read_bytes()
        with patch.object(service, "supervise", side_effect=lambda *_: witness.chmod(0o644)), \
                self.assertRaises(seal.Refusal):
            self.advance("start")
        self.assertEqual((self.home/"owner").read_bytes(), marker)
        with self.assertRaises(seal.Refusal):
            self.advance("remove")

    def test_foreign_journal_entries(self):
        self.initialized()
        self.owner.publish("installed")
        prior = (self.home/"owner").read_bytes()
        for name in ("witness.new", "checkpoint.staged", "pending", "checkpoint",
                     "restored", "pending.new", "checkpoint.new", "restored.new"):
            path = self.home/"journal"/name
            with self.subTest(name=name):
                try:
                    with patch.object(service, "supervise", side_effect=lambda *_: path.write_bytes(b"foreign")), \
                            self.assertRaises(seal.Refusal):
                        self.advance("start")
                    with self.assertRaises(seal.Refusal):
                        self.advance("remove")
                    self.assertTrue(path.is_file())
                finally:
                    path.unlink(missing_ok=True)
                    (self.home/"owner").write_bytes(prior)

    def test_unrelated_data_during_session(self):
        self.altered_session("data/base/other")

    def test_protected_configuration_during_session(self):
        self.altered_session("data/postgresql.conf")

    def test_interrupt_before_first_rename(self):
        self.pending("reserved")
        self.advance("remove")
        self.assertFalse(self.home.exists())

    def test_interrupted_staging_resumed(self):
        self.owner.publish("reserved")
        install.store_members(RELEASE_FILES)
        self.pending("staged")
        with patch.object(install, "initialize", side_effect=InterruptedError), \
                self.assertRaises(InterruptedError):
            self.advance("apply")
        self.assertEqual(self.owner.inspect(RELEASE_FILES), "staged")

    def test_interrupted_removal(self):
        self.stage()
        self.pending("removing", self.owner.resources("staged") | {"prior": "staged"})
        self.advance("remove")
        self.assertFalse(self.home.exists())

    def test_read_only_and_start_do_not_promote(self):
        self.owner.publish("reserved")
        install.store_members(RELEASE_FILES)
        self.pending("staged")
        for action in ("status", "preflight", "start"):
            with self.assertRaises(seal.Refusal):
                self.advance(action)
            self.assertTrue((self.home/"owner.next").is_file())

    def test_malformed_or_out_of_order_pending_rejected(self):
        self.stage()
        original = (self.home/"owner").read_bytes()
        for marker in (original, original+b"!", self.owner.encode("reserved",
                       self.owner.resources("reserved"))):
            (self.home/"owner.next").write_bytes(marker)
            with self.assertRaises(seal.Refusal):
                self.advance("remove")
            self.assertEqual((self.home/"owner").read_bytes(), original)
            self.assertEqual((self.home/"owner.next").read_bytes(), marker)

    def test_extra_directory_or_link_preserved(self):
        self.stage()
        other = self.home/"release/other"
        for link in (False, True):
            with self.subTest(link=link):
                if link:
                    other.symlink_to(self.root, target_is_directory=True)
                else:
                    other.mkdir()
                try:
                    with self.assertRaises(seal.Refusal):
                        self.owner.inspect(RELEASE_FILES)
                finally:
                    other.unlink() if link else other.rmdir()

    def test_nested_foreign_entry_preserved(self):
        self.initialized()
        foreign = self.home/"data/base/foreign"
        foreign.write_bytes(b"unowned")
        with self.assertRaises(seal.Refusal):
            self.advance("remove")
        self.assertEqual(foreign.read_bytes(), b"unowned")

    def test_missing_subtree(self):
        self.initialized()
        (self.home/"data/base").rmdir()
        with self.assertRaises(seal.Refusal):
            self.owner.inspect(RELEASE_FILES)

    def test_changed_ledger_bytes_and_mode(self):
        self.initialized()
        witness = self.home/"journal/witness"
        witness.write_bytes(b"other")
        with self.assertRaises(seal.Refusal):
            self.owner.inspect(RELEASE_FILES)
        witness.write_bytes(b"state")
        witness.chmod(0o500)
        with self.assertRaises(seal.Refusal):
            self.owner.inspect(RELEASE_FILES)

    def test_bounded_owner_before_read(self):
        self.stage()
        with (self.home/"owner").open("wb") as out:
            out.truncate(16385)
        with patch.object(Path, "open", side_effect=AssertionError("unbounded read")), \
                self.assertRaises(seal.Refusal):
            self.owner.inspect(RELEASE_FILES)

    def test_bounded_payload_before_read(self):
        self.stage()
        file = self.home/"release"/seal.BINARY
        file.chmod(0o600)
        file.write_bytes(b"damaged, too large")
        file.chmod(0o500)
        with patch.object(Path, "open", side_effect=AssertionError("unbounded read")), \
                self.assertRaises(seal.Refusal):
            install.intact(RELEASE_FILES)
