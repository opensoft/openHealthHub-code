"""Crash probes run inside the isolated hub. The supervisor receives no site secrets."""
import unittest
from pathlib import Path

from probe import Service, item, new_route, pg, sql, RUNNER


class Restart(unittest.TestCase):
    def setUp(self):
        self.assertTrue(RUNNER.is_file(), "missing independently restartable recovery service")
        self.service = Service(new_route())
        self.addCleanup(self.service.close)
        self.service.provision()
        self.service.activate()
        self.first = item(self.service.binding)

    def test_orderly_stop(self):
        peer = self.service
        peer.proc.stdin.close()
        self.assertEqual(peer.proc.wait(timeout=4), 0)
        peer.restart()
        peer.proc.stdin.write(b"{")
        peer.proc.stdin.close()
        self.assertNotEqual(peer.proc.wait(timeout=4), 0)

    def test_before_commit(self):
        peer = self.service
        revision = peer.revision
        with peer.block_write():
            peer.submit("source", "admit", item=self.first)
            peer.wait_for_writer()
            peer.stop()
        self.assertEqual(peer.committed(), revision)
        peer.open()
        self.assertEqual(peer.status()["jobs"], 0)

    def test_after_commit_before_acknowledgement(self):
        peer = self.service
        revision = peer.revision
        peer.stop_before_reply("source", "admit", item=self.first)
        peer.open()
        self.assertEqual(peer.committed(), revision + 1)
        self.assertEqual(peer.status()["jobs"], 1)
        self.assertEqual(peer.call("source", "admit", item=self.first)["result"], "known")
        self.assertEqual(peer.status()["jobs"], 1)

    def test_database_restart(self):
        peer = self.service
        peer.ok("source", "admit", item=self.first)
        original = peer.committed()
        identity = sql("SELECT system_identifier FROM pg_control_system()")
        pg("stop")
        try:
            self.assertFalse(peer.responsive())
        finally:
            pg("start")
        peer.restart()
        self.assertEqual(sql("SELECT system_identifier FROM pg_control_system()"), identity)
        self.assertEqual(peer.committed(), original)
        self.assertEqual(peer.status()["jobs"], 1)

    def test_unverified_restart(self):
        peer = self.service
        peer.stop()
        witness = Path("witness")
        saved = witness.read_bytes()
        witness.unlink()
        self.assertFalse(peer.reopens())
        witness.write_bytes(saved[:-1] + bytes([saved[-1] ^ 1]))
        self.assertFalse(peer.reopens())
        witness.write_bytes(saved)
        peer.open()
        self.assertEqual(peer.status()["jobs"], 0)

    def test_authority_required_after_restart(self):
        peer = self.service
        peer.restart()
        for authority in ("source", "destination", "pause"):
            with self.subTest(authority=authority):
                peer.unavailable = authority
                peer.denied("source", "admit", item=self.first)
        peer.unavailable = None
        self.assertEqual(peer.status()["jobs"], 0)
        peer.ok("operator", "pause")
        peer.restart()
        peer.denied("source", "admit", item=self.first)
        self.assertEqual(peer.status()["jobs"], 0)

    def test_extra_fields_rejected(self):
        self.service.denied("source", "admit", item=dict(self.first, facts="prohibited"))

    def test_wrong_binding_and_role(self):
        peer = self.service
        peer.denied("destination", "admit", item=self.first)
        peer.denied("source", "admit", item=item(new_route()))
        peer.denied("source", "admit", item=dict(self.first, facts="prohibited"))
        self.assertEqual(peer.status()["jobs"], 0)

    def test_conflicting_replay_held(self):
        peer = self.service
        peer.ok("source", "admit", item=self.first)
        changed = item(peer.binding)
        changed["event"]["message_id"] = self.first["event"]["message_id"]
        peer.denied("source", "admit", item=changed)
        self.assertEqual(peer.status()["held"], 1)
        self.assertEqual(peer.status()["jobs"], 1)

    def test_pins_and_identity_separation(self):
        peer = self.service
        peer.stop()
        peer.boot["binding"]["facts_pin"] = "0"*64
        self.assertFalse(peer.reopens())

    def test_non_distinct_keys(self):
        peer = self.service
        peer.stop()
        peer.keys["approver"] = peer.keys["editor"]
        self.assertFalse(peer.reopens())

    def test_invalid_version(self):
        self.first["event"]["change"]["targets"][0]["version"] = 0
        self.service.denied("source", "admit", item=self.first)
        self.assertEqual(self.service.status()["jobs"], 0)

    def test_no_implicit_reprovision(self):
        peer = self.service
        peer.stop()
        self.assertFalse(peer.reopens("init"))
        peer.open()
        self.assertEqual(peer.status()["jobs"], 0)
