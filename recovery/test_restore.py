"""Replay and checkpoint tests for a fresh service and independent ledgers."""
from pathlib import Path
import unittest

from probe import Service, ident, item, new_route, receipt, send, sql, signature


class Restore(unittest.TestCase):
    def setUp(self):
        self.peer = peer = Service(new_route())
        self.addCleanup(peer.close)
        peer.provision()
        peer.activate()
        self.job = item(peer.binding)
        self.delivery = self.job["event"]["delivery_id"]
        peer.ok("source", "admit", item=self.job)
        self.lease = peer.ok("worker", "acquire", delivery=self.delivery)["lease"]
        self.proof = receipt(self.job)
        self.request = ident()
        peer.ok("operator", "backup")
        self.checkpoint = Path("checkpoint").read_bytes()
        self.before = peer.generation

    def evidence(self):
        return dict(intents=[self.job], receipts=[self.proof], consumed=[self.request], held=[])

    def commit(self):
        self.peer.ok("worker", "dispatch", lease=self.lease)
        self.peer.ok("destination", "complete", lease=self.lease, proof=self.proof)
        self.peer.ok("destination", "consume", delivery=self.delivery, request=self.request)

    def restore(self):
        peer = self.peer
        peer.ok("operator", "restore")
        self.assertGreater(peer.generation, self.before)
        peer.restart()
        status = peer.status()
        self.assertEqual(status["path"], "paused")
        self.assertEqual(status["receipts"], 1)
        self.assertEqual(status["consumed"], 1)
        peer.denied("destination", "complete", lease=self.lease, proof=self.proof)

    def test_new_challenge_does_not_reenable_old_worker_key(self):
        self.commit()
        peer = self.peer
        previous = peer.keys["operator"]
        self.restore()
        peer.ok("operator", "compare", **self.evidence())
        peer.ok("approver", "resume")
        frame = peer.envelope("operator", "pause")
        frame["signature"] = signature(previous, frame["payload"].encode())
        send(peer.proc, frame)
        self.assertEqual(peer.observe()["result"], "denied")
        self.assertEqual(peer.status()["path"], "hub")

    def test_rebuild_from_verified_backup(self):
        self.commit()
        query = "SELECT pg_relation_filenode('recovery'::regclass)"
        prior = sql(query)
        self.restore()
        self.assertNotEqual(sql(query), prior)
        self.assertEqual(Path("restored").read_bytes(), self.checkpoint)
        self.assertNotEqual(Path("witness").read_bytes(), self.checkpoint)

    def test_older_checkpoint_is_rejected(self):
        self.commit()
        self.peer.ok("operator", "backup")
        Path("checkpoint").write_bytes(self.checkpoint)
        self.peer.denied("operator", "restore")
        self.assertEqual(self.peer.status()["path"], "paused")
        self.peer.denied("operator", "compare", **self.evidence())

    def test_restore_after_revoke(self):
        self.commit()
        peer = self.peer
        peer.ok("source", "revoke")
        self.restore()
        peer.denied("approver", "resume")
        peer.denied("operator", "compare", **self.evidence())
        peer.denied("destination", "consume", delivery=self.delivery, request=ident())
        self.assertEqual(peer.status()["path"], "paused")

    def test_reconcile_and_resume(self):
        self.commit()
        peer = self.peer
        previous = peer.envelope("operator", "pause")
        peer.ok("operator", "pause")
        self.restore()
        send(peer.proc, previous)
        self.assertEqual(peer.observe()["result"], "denied")
        peer.denied("approver", "resume")
        peer.ok("operator", "compare", **self.evidence())
        peer.denied("editor", "resume")
        peer.denied("operator", "resume")
        peer.denied("approver", "resume")
        peer.ok("operator", "compare", **self.evidence())
        peer.ok("approver", "resume")
        self.assertEqual(peer.status()["path"], "hub")
        peer.denied("destination", "consume", delivery=self.delivery, request=self.request)
        peer.ok("destination", "consume", delivery=self.delivery, request=ident())
        self.assertEqual(peer.status()["consumed"], 2)

    def test_compare_counts_do_not_establish_identity(self):
        self.commit()
        self.restore()
        peer = self.peer
        for mismatch in (dict(intents=[item(peer.binding)]), dict(receipts=[]),
                         dict(receipts=[self.proof]*2), dict(consumed=[ident()]),
                         dict(held=[self.delivery])):
            peer.denied("operator", "compare", **(self.evidence() | mismatch))
            peer.denied("approver", "resume")
            self.assertEqual(peer.status()["path"], "paused")
        peer.unavailable = "source"
        peer.denied("operator", "compare", **self.evidence())
        peer.unavailable = None
        peer.denied("approver", "resume")
        self.assertEqual(peer.status()["path"], "paused")

    def test_bad_backup_stops_work(self):
        peer = self.peer
        image = Path("checkpoint")
        image.write_bytes(self.checkpoint[:-1])
        peer.denied("operator", "restore")
        peer.restart()
        self.assertEqual(peer.status()["path"], "paused")
        peer.denied("operator", "compare", intents=[self.job], receipts=[], held=[], consumed=[])
        peer.denied("approver", "resume")

    def test_stale_database_cannot_supply_witness(self):
        peer = self.peer
        sql("CREATE TABLE prior AS SELECT * FROM recovery")
        self.addCleanup(sql, "DROP TABLE prior")
        revision = peer.revision
        self.commit()
        peer.stop()
        # Deliberately restore only this disposable hub row. Neither peer is altered.
        sql("UPDATE recovery SET revision=prior.revision,body=prior.body FROM prior")
        self.assertEqual(peer.committed(), revision)
        self.assertFalse(peer.reopens())

    def test_pause_invalidates_comparison(self):
        self.commit()
        self.restore()
        peer = self.peer
        peer.ok("operator", "compare", **self.evidence())
        peer.ok("operator", "pause")
        peer.denied("approver", "resume")
        self.assertEqual(peer.status()["path"], "paused")
