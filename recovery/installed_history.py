"""Separate installed streams for late effects and recovery of changes."""
from uuid import uuid4
import unittest


class InstalledHistory(unittest.TestCase):
    def test_streams(self):
        x = self.runbook
        initial = x.ledger()
        x.kill_chart(0, "after")
        x.kill_chart(1, "after")
        first, second = x.sweep()
        for task in (first, second):
            self.assertEqual(x.admit(task), "ok")
        x.worker_loss(first)
        x.retry(first)
        self.assertEqual(x.deliver(first, "before"), "absent")
        x.retry(first)
        self.assertEqual(x.deliver(first, "ordinary"), "accepted")
        self.assertEqual(x.lease["attempt"], 3)
        self.assertEqual(x.deliver(second, "ordinary"), "accepted")
        for visit, task in enumerate((first, second)):
            x.review(task, visit)
        x.backup()
        for visit, change in enumerate(("correction", "withdrawal")):
            x.change(visit, change)
            task, = x.sweep()
            self.assertEqual(task["sequence"], 2)
            self.assertEqual(task["event"]["change"]["type"], change)
            self.assertEqual(x.admit(task), "ok")
            boundary = "after" if visit == 0 else "restore"
            self.assertEqual(x.deliver(task, boundary), "accepted")
        self.assertEqual(x.status()["path"], "paused")
        self.assertEqual(x.status()["receipts"], 4)
        self.assertEqual(x.compare(), "ok")
        self.assertEqual(x.resume("approver"), "ok")
        for stale in (first, second, task):
            self.assertEqual(x.consume(stale, str(uuid4())), "denied")
        self.assertEqual(x.status()["consumed"], 2)
        self.assertTrue(x.relay.handle(0, "withdrawn", visit=1))
        after = x.ledger()
        self.assertEqual(after["accepted"], initial["accepted"]+4)
        self.assertEqual(after["receipts"], initial["receipts"]+4)
        self.assertEqual(after["billing"], initial["billing"])
        self.assertEqual(after["batches"], initial["batches"])
        self.assertEqual(x.sweep(), [])

    def test_fence_during_effect(self):
        x = self.runbook
        x.kill_chart(2, "after")
        task, = x.sweep()
        self.assertEqual(x.admit(task), "ok")
        before = x.ledger()
        self.assertEqual(x.deliver(task, "fence"), "refused")
        self.assertEqual(x.status()["path"], "paused")
        self.assertEqual(x.status()["receipts"], 4)
        self.assertEqual(before, x.ledger())
