"""Two-way handoff, nonrenewable bounds and refusal of stale generations."""
import unittest

from probe import Service, item, new_route, receipt


class Handback(unittest.TestCase):
    def setUp(self):
        self.peer = peer = Service(new_route())
        self.addCleanup(peer.close)
        peer.provision()
        peer.activate()
        self.intents = []
        self.receipts = []

    def evidence(self):
        return dict(intents=self.intents, receipts=self.receipts, held=[], consumed=[])

    def settle(self, path):
        peer = self.peer
        job = item(peer.binding)
        proof = receipt(job)
        peer.ok("source", "admit", item=job)
        key = job["event"]["delivery_id"]
        role = "worker" if path == "hub" else "direct"
        other = "direct" if path == "hub" else "worker"
        peer.denied(other, "acquire", delivery=key)
        lease = peer.ok(role, "acquire", delivery=key)["lease"]
        peer.ok(role, "dispatch", lease=lease)
        peer.ok("destination", "complete", lease=lease, proof=proof)
        self.intents.append(job)
        self.receipts.append(proof)

    def test_both_directions(self):
        peer = self.peer
        self.settle("hub")
        for target in ("direct", "hub"):
            previous = peer.generation
            peer.ok("operator", "fence", target=target)
            self.assertEqual(peer.status()["path"], "paused")
            self.assertGreater(peer.generation, previous)
            peer.restart()
            peer.denied("source", "admit", item=item(peer.binding))
            peer.denied("approver", "resume")
            peer.ok("operator", "compare", **self.evidence())
            peer.ok("approver", "resume")
            self.assertEqual(peer.status()["path"], target)
            peer.denied("worker", "acquire", delivery=self.receipts[-1]["delivery_id"])
            self.settle(target)
        self.assertEqual(peer.status()["receipts"], 3)

    def test_interrupted_handoff(self):
        peer = self.peer
        job = item(peer.binding)
        key = job["event"]["delivery_id"]
        peer.ok("source", "admit", item=job)
        lease = peer.ok("worker", "acquire", delivery=key)["lease"]
        peer.ok("operator", "fence", target="direct")
        peer.restart()
        peer.denied("destination", "complete", lease=lease, proof=receipt(job))
        peer.denied("operator", "compare", **self.evidence())
        peer.denied("approver", "resume")
        for actor in ("worker", "direct"):
            peer.denied(actor, "acquire", delivery=key)
        self.assertEqual(peer.status()["path"], "paused")
        peer.ok("operator", "hold", delivery=key)
        peer.ok("operator", "compare", intents=[job], receipts=[], held=[key], consumed=[])
        peer.ok("approver", "resume")
        self.assertEqual(peer.status()["held"], 1)
        peer.denied("direct", "acquire", delivery=key)

    def test_transfer_is_bound_to_one_successor(self):
        peer = self.peer
        peer.denied("operator", "fence", target="hub")
        peer.denied("editor", "fence", target="direct")
        peer.ok("operator", "fence", target="direct")
        peer.denied("operator", "fence", target="hub")
        peer.ok("operator", "compare", **self.evidence())
        peer.ok("approver", "resume")
        self.assertEqual(peer.status()["path"], "direct")

    def test_no_handoff_after_revocation(self):
        peer = self.peer
        peer.ok("operator", "fence", target="direct")
        peer.ok("operator", "compare", **self.evidence())
        peer.ok("destination", "revoke")
        peer.denied("approver", "resume")
        peer.denied("operator", "fence", target="hub")
        self.assertEqual(peer.status()["path"], "paused")

    def test_decision_exhaustion(self):
        peer = self.peer
        peer.ok("operator", "backup")
        while peer.status()["decisions"] < 64:
            before = peer.status()["decisions"]
            peer.call("operator", "pause")
            self.assertEqual(peer.status()["decisions"], before+1)
        peer.restart()
        self.assertEqual(peer.status()["decisions"], 64)
        peer.denied("operator", "restore")
        self.assertEqual(peer.status()["path"], "paused")
        self.assertEqual(peer.status()["decisions"], 64)
        self.assertTrue(peer.status()["retired"])
        peer.denied("approver", "resume")
