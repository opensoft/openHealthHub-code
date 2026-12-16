"""Ownership and retry boundaries under independent process loss."""
import time
import unittest

from probe import Service, item, new_route, ident, receipt


class Ownership(unittest.TestCase):
    def setUp(self):
        self.peer = peer = Service(new_route())
        self.addCleanup(peer.close)
        peer.provision()
        peer.activate()
        self.job = item(peer.binding)
        self.identity = self.job["event"]["delivery_id"]
        peer.ok("source", "admit", item=self.job)

    def acquire(self, job=None):
        key = (job or self.job)["event"]["delivery_id"]
        return self.peer.ok("worker", "acquire", delivery=key)["lease"]

    def test_concurrent_lease(self):
        first = self.acquire()
        peer = self.peer
        peer.denied("worker", "acquire", delivery=self.identity)
        peer.restart()
        peer.denied("worker", "acquire", delivery=self.identity)
        peer.ok("worker", "dispatch", lease=first)
        peer.denied("worker", "complete", lease=first, proof=receipt(self.job))
        peer.ok("destination", "complete", lease=first, proof=receipt(self.job))
        peer.denied("destination", "complete", lease=first, proof=receipt(self.job))
        self.assertEqual(peer.status()["receipts"], 1)

    def test_single_send_fence(self):
        peer = self.peer
        lease = self.acquire()
        peer.denied("source", "dispatch", lease=lease)
        peer.ok("worker", "dispatch", lease=lease)
        peer.restart()
        peer.denied("worker", "dispatch", lease=lease)
        peer.ok("operator", "pause")
        peer.denied("destination", "complete", lease=lease, proof=receipt(self.job))

    def test_stale_credential_and_unknown_fields(self):
        peer = self.peer
        peer.denied("source", "admit", item=dict(self.job, extra=True))
        peer.denied("worker", "acquire", delivery=self.identity, override=True)
        lease = self.acquire()
        peer.ok("worker", "dispatch", lease=lease)
        peer.denied("destination", "complete", lease=lease, proof=dict(receipt(self.job), status="retry"))
        self.assertEqual(peer.status()["receipts"], 0)

    def test_bounded_pool(self):
        peer = self.peer
        self.acquire()
        second, third = item(peer.binding), item(peer.binding)
        for job in (second, third):
            peer.ok("source", "admit", item=job)
        lease = self.acquire(second)
        peer.denied("worker", "acquire", delivery=third["event"]["delivery_id"])
        peer.ok("worker", "dispatch", lease=lease)
        peer.ok("destination", "complete", lease=lease, proof=receipt(second))
        self.assertNotEqual(self.acquire(third), lease)

    def test_order_and_gap(self):
        peer = self.peer
        gap = item(peer.binding)
        gap["sequence"] = 3
        peer.ok("source", "admit", item=gap)
        peer.denied("worker", "acquire", delivery=gap["event"]["delivery_id"])
        self.assertEqual(peer.status()["held"], 1)
        self.acquire()
        self.assertEqual(peer.status()["jobs"], 2)

    def test_unknown_or_contradictory(self):
        peer = self.peer
        lease = self.acquire()
        peer.ok("worker", "dispatch", lease=lease)
        peer.denied("destination", "complete", lease=lease, proof=receipt(item(peer.binding)))
        peer.restart()
        peer.denied("worker", "acquire", delivery=self.identity)
        self.assertEqual(peer.status()["receipts"], 0)

    def test_receiver_verification_is_independent(self):
        peer = self.peer
        lease = self.acquire()
        peer.denied("destination", "resolve", lease=lease, proof=receipt(self.job))
        peer.ok("worker", "dispatch", lease=lease)
        peer.denied("operator", "resolve", lease=lease, proof=receipt(self.job))
        peer.unavailable = "destination"
        peer.denied("destination", "resolve", lease=lease, proof=receipt(self.job))
        peer.unavailable = None
        peer.ok("destination", "resolve", lease=lease, proof=receipt(self.job))
        self.assertEqual(peer.status()["receipts"], 1)

    def test_lease_and_budget(self):
        peer = self.peer
        late = None
        for attempt, delay in enumerate((2, 4, None), start=1):
            lease = self.acquire()
            self.assertNotEqual(lease, late)
            self.assertEqual(lease["attempt"], attempt)
            self.assertEqual(lease["expires"]-lease["start"], 30000)
            peer.ok("worker", "dispatch", lease=lease)
            peer.restart()
            peer.denied("destination", "absent", lease=lease)
            time.sleep(30.04)
            peer.denied("destination", "complete", lease=lease, proof=receipt(self.job))
            peer.denied("worker", "acquire", delivery=self.identity)
            result = peer.ok("destination", "absent", lease=lease)
            peer.restart()
            peer.denied("worker", "acquire", delivery=self.identity)
            if delay is not None:
                self.assertEqual(result["delay"], delay)
                time.sleep(delay)
            late = lease
        self.assertEqual(peer.status()["held"], 1)
        other = item(peer.binding)
        peer.ok("source", "admit", item=other)
        self.assertEqual(self.acquire(other)["attempt"], 1)
