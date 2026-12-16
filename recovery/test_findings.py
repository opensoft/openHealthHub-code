"""Recovery windows and authority regressions from the local panel."""
from pathlib import Path
import time
import unittest

from probe import Service, ident, item, new_route, receipt, sql


def key(task):
    return task["event"]["delivery_id"]


class Windows(unittest.TestCase):
    def setUp(self):
        self.peer = peer = Service(new_route())
        self.addCleanup(peer.close)
        peer.provision()
        peer.activate()
        self.first = item(peer.binding)
        peer.ok("source", "admit", item=self.first)

    def lease(self, task):
        return self.peer.ok("worker", "acquire", delivery=key(task))["lease"]

    def settle(self, task, action="read_final_facts"):
        proof = dict(receipt(task), action=action)
        token = self.lease(task)
        self.peer.ok("worker", "dispatch", lease=token)
        self.peer.ok("destination", "complete", lease=token, proof=proof)
        return proof

    def test_abort_after_stage(self):
        peer = self.peer
        revision = peer.revision
        sql("CREATE FUNCTION stop_here() RETURNS trigger LANGUAGE plpgsql AS "
            "$$ BEGIN PERFORM pg_sleep(5); RETURN NEW; END $$")
        self.addCleanup(sql, "DROP FUNCTION stop_here() CASCADE")
        sql("CREATE CONSTRAINT TRIGGER delayed AFTER UPDATE ON recovery "
            "DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION stop_here()")
        peer.submit("source", "admit", item=item(peer.binding))
        query = ("SELECT pid FROM pg_stat_activity WHERE wait_event='PgSleep' "
                 "AND query='COMMIT' AND datname=current_database()")
        peer.until(lambda: Path("pending").exists() and sql(query).isdigit())
        peer.stop()
        self.assertEqual(sql("SELECT pg_terminate_backend(pid,3000) FROM ("+query+") q"), "t")
        self.assertEqual(peer.committed(), revision)
        self.assertTrue(peer.reopens())
        self.assertEqual(peer.status()["jobs"], 1)
        self.assertFalse(Path("pending").exists())

    def test_no_ack_escaped(self):
        peer = self.peer
        peer.stop_before_reply("source", "admit", item=item(peer.binding))
        peer.open()
        self.assertEqual(peer.status()["jobs"], 2)

    def test_lost_lease(self):
        peer = self.peer
        delivery = key(self.first)
        peer.stop_before_reply("worker", "acquire", delivery=delivery)
        peer.open()
        evidence = dict(delivery=delivery, attempt=1)
        peer.denied("destination", "missing", **evidence)
        time.sleep(30.06)
        peer.denied("worker", "acquire", delivery=delivery)
        peer.denied("destination", "missing", delivery=delivery, attempt=2)
        peer.denied("worker", "missing", **evidence)
        self.assertEqual(peer.ok("destination", "missing", **evidence)["delay"], 2)
        peer.denied("worker", "acquire", delivery=delivery)
        time.sleep(2.02)
        self.assertEqual(self.lease(self.first)["attempt"], 2)
        peer.denied("destination", "missing", **evidence)

    def reconcile(self, transition):
        peer = self.peer
        peer.ok("operator", "backup")
        lease = self.lease(self.first)
        peer.ok("worker", "dispatch", lease=lease)
        proof = receipt(self.first)
        if transition == "restore":
            peer.ok("operator", "restore")
        else:
            peer.ok("operator", "fence", target="direct")
        peer.restart()
        peer.denied("destination", "resolve", lease=lease, proof=proof)
        peer.denied("operator", "confirm", proof=proof)
        peer.denied("approver", "resume")
        peer.ok("destination", "confirm", proof=proof)
        peer.denied("destination", "confirm", proof=proof)
        self.assertEqual(peer.status()["path"], "paused")
        peer.ok("operator", "compare", intents=[self.first], receipts=[proof], held=[], consumed=[])
        peer.ok("approver", "resume")
        self.assertEqual(peer.status()["receipts"], 1)

    def test_restore_lost_proof(self):
        self.reconcile("restore")

    def test_handoff_lost_proof(self):
        self.reconcile("fence")

    def test_match_expires(self):
        peer = self.peer
        proof = self.settle(self.first)
        peer.ok("operator", "pause")
        evidence = dict(intents=[self.first], receipts=[proof], held=[], consumed=[])
        peer.ok("operator", "compare", **evidence)
        peer.unavailable = "source"
        peer.denied("approver", "resume")
        peer.unavailable = None
        peer.restart()
        peer.denied("approver", "resume")
        peer.ok("operator", "compare", **evidence)
        peer.ok("approver", "resume")

    def test_superseded_and_withdrawn_reads(self):
        peer = self.peer
        proof = self.settle(self.first)
        peer.ok("operator", "backup")
        previous = self.first["event"]
        withdrawal = item(peer.binding)
        withdrawal["sequence"] = 2
        withdrawal["event"].update(encounter_ref=previous["encounter_ref"],
                                   change=dict(type="withdrawal", reason="withdrawn",
                                               targets=previous["change"]["targets"]))
        peer.ok("source", "admit", item=withdrawal)
        withdrawn = self.settle(withdrawal, "review_withdrawal")
        peer.ok("operator", "restore")
        peer.ok("operator", "compare", intents=[self.first, withdrawal],
                receipts=[proof, withdrawn], held=[], consumed=[])
        peer.ok("approver", "resume")
        for task in (self.first, withdrawal):
            with self.subTest(task=task["sequence"]):
                peer.denied("destination", "consume", delivery=key(task), request=ident())
        self.assertEqual(peer.status()["consumed"], 0)

    def test_terminal_holds_free_slots(self):
        peer = self.peer
        second, third = item(peer.binding), item(peer.binding)
        for task in (second, third):
            peer.ok("source", "admit", item=task)
        one, two = self.lease(self.first), self.lease(second)
        peer.ok("worker", "dispatch", lease=one)
        peer.denied("destination", "complete", lease=one, proof=receipt(second))
        conflict = item(peer.binding)
        conflict["event"]["message_id"] = second["event"]["message_id"]
        peer.denied("source", "admit", item=conflict)
        peer.restart()
        for old in (one, two):
            peer.denied("worker", "dispatch", lease=old)
        self.assertEqual(self.lease(third)["attempt"], 1)

    def test_large_comparison(self):
        peer = self.peer
        tasks = [self.first]
        effects = [self.settle(self.first)]
        for _ in range(8):
            task = item(peer.binding)
            task["event"]["change"]["targets"].extend(
                dict(kind="Condition", ref=ident(), version=1) for _ in range(127))
            peer.ok("source", "admit", item=task)
            tasks.append(task)
            effects.append(self.settle(task))
        peer.ok("operator", "fence", target="direct")
        evidence = dict(intents=tasks, receipts=effects, held=[], consumed=[])
        peer.ok("operator", "compare", **evidence)
        tasks[-1]["event"]["change"]["targets"][-1]["version"] = 2
        peer.denied("operator", "compare", **evidence)
        peer.denied("approver", "resume")

    def test_effect_once_and_current(self):
        peer = self.peer
        lease = self.lease(self.first)
        peer.denied("destination", "effect", lease=lease)
        peer.ok("worker", "dispatch", lease=lease)
        peer.unavailable = "pause"
        peer.denied("destination", "effect", lease=lease)
        peer.unavailable = None
        peer.denied("worker", "effect", lease=lease)
        peer.ok("destination", "effect", lease=lease)
        peer.restart()
        peer.denied("destination", "effect", lease=lease)
        other = item(peer.binding)
        peer.ok("source", "admit", item=other)
        stale = self.lease(other)
        peer.ok("worker", "dispatch", lease=stale)
        peer.ok("operator", "fence", target="direct")
        peer.denied("destination", "effect", lease=stale)

    def test_backup_interrupt(self):
        peer = self.peer
        peer.ok("operator", "backup")
        prior = Path("checkpoint").read_bytes()
        with peer.block_write():
            peer.submit("operator", "backup")
            peer.wait_for_writer()
            peer.stop()
        peer.open()
        self.assertEqual(prior, Path("checkpoint").read_bytes())
        peer.ok("operator", "restore")
        self.assertEqual(prior, Path("restored").read_bytes())

    def test_conflict_stops_successors(self):
        peer = self.peer
        self.settle(self.first)
        previous = self.first["event"]
        change = item(peer.binding)
        change["sequence"] = 2
        targets = previous["change"]["targets"]
        change["event"].update(encounter_ref=previous["encounter_ref"],
                               change=dict(type="correction", previous=targets,
                                           targets=[dict(targets[0], version=2)]))
        peer.ok("source", "admit", item=change)
        lease = self.lease(change)
        conflict = item(peer.binding)
        conflict["event"]["message_id"] = previous["message_id"]
        peer.denied("source", "admit", item=conflict)
        peer.restart()
        peer.denied("worker", "dispatch", lease=lease)
        peer.denied("destination", "resolve", lease=lease,
                    proof=dict(receipt(change), action="read_corrected_facts"))
        self.assertEqual(peer.status()["held"], 2)
        other = item(peer.binding)
        peer.ok("source", "admit", item=other)
        self.lease(other)

    def test_no_unsent_completion(self):
        peer = self.peer
        lease = self.lease(self.first)
        proof = receipt(self.first)
        peer.denied("destination", "complete", lease=lease, proof=proof)
        self.assertEqual(peer.status()["receipts"], 0)
        peer.ok("worker", "dispatch", lease=lease)
        peer.restart()
        peer.ok("destination", "complete", lease=lease, proof=proof)

    def test_recover_committed_stage(self):
        peer = self.peer
        prior = Path("witness").read_bytes()
        peer.ok("source", "admit", item=item(peer.binding))
        peer.stop()
        Path("witness").rename("pending")
        Path("witness").write_bytes(prior)
        peer.open()
        self.assertEqual(peer.status()["jobs"], 2)
        self.assertFalse(Path("pending").exists())

    def test_committed_stage_with_stale_row_is_not_aborted(self):
        peer = self.peer
        sql("CREATE TABLE prior AS SELECT * FROM recovery")
        self.addCleanup(sql, "DROP TABLE prior")
        prior = Path("witness").read_bytes()
        peer.ok("source", "admit", item=item(peer.binding))
        peer.stop()
        Path("witness").rename("pending")
        Path("witness").write_bytes(prior)
        sql("UPDATE recovery SET revision=prior.revision,body=prior.body FROM prior")
        self.assertFalse(peer.reopens())
