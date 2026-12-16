"""Exercise true wall duration in a separate, independently bounded run."""
import time
import unittest

from probe import Service, new_route, item


class Lifetime(unittest.TestCase):
    def test_original_deadline(self):
        peer = Service(new_route())
        self.addCleanup(peer.close)
        peer.provision()
        start = time.monotonic()
        peer.activate()
        self.assertFalse(peer.status()["retired"])
        peer.ok("operator", "backup")
        time.sleep(18)
        peer.restart()
        peer.ok("operator", "restore")
        peer.ok("operator", "compare", intents=[], receipts=[], consumed=[], held=[])
        peer.ok("approver", "resume")
        self.assertEqual(peer.status()["path"], "hub")
        time.sleep(max(0, start+240.1-time.monotonic()))
        peer.restart()
        self.assertEqual(peer.status()["path"], "paused")
        self.assertEqual(peer.status()["retired"], True)
        peer.denied("operator", "restore")
        peer.denied("source", "admit", item=item(peer.binding))
        self.assertEqual(peer.status()["jobs"], 0)
