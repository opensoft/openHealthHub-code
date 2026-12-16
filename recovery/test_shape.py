"""All privileged operations reject unrecognized arguments."""
import unittest
from probe import Service, new_route


class ClosedShape(unittest.TestCase):
    def test_no_parameter_smuggling(self):
        peer = Service(new_route())
        self.addCleanup(peer.close)
        peer.provision()
        for role, operation in (("editor", "draft"), ("auditor", "status"),
                                ("operator", "pause"), ("source", "revoke")):
            with self.subTest(operation=operation):
                peer.denied(role, operation, override=True)
        self.assertEqual(peer.revision, 0)
        peer.activate()

    def test_resolution_cannot_settle_an_unsent_first_attempt(self):
        from probe import item, receipt
        peer = Service(new_route())
        self.addCleanup(peer.close)
        peer.provision()
        peer.activate()
        task = item(peer.binding)
        peer.ok("source", "admit", item=task)
        lease = peer.ok("worker", "acquire", delivery=task["event"]["delivery_id"])["lease"]
        proof = receipt(task)
        peer.denied("destination", "resolve", lease=lease, proof=proof)
        self.assertEqual(peer.status()["receipts"], 0)
        peer.ok("worker", "dispatch", lease=lease)
        peer.ok("destination", "resolve", lease=lease, proof=proof)
