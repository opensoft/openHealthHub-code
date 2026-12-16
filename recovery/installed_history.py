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
        self.assertEqual(x.deliver(second, "ordinary"), "accepted")
        self.assertEqual(x.ledger()["receipts"], initial["receipts"]+1)
        x.retry(first)
        self.assertEqual(x.deliver(first, "before"), "absent")
        x.retry(first)
        self.assertEqual(x.deliver(first, "ordinary"), "accepted")
        self.assertEqual(x.lease["attempt"], 3)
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
        x.hold(task)
        self.assertEqual(x.compare(), "ok")
        self.assertEqual(x.resume("approver"), "ok")
        self.assertEqual(x.status()["path"], "direct")
        self.assertEqual(x.status()["held"], 1)
        self.assertEqual(x.blocked(task), "denied")
        x.kill_chart(3, "after")
        pending, other = x.sweep()
        self.assertEqual(pending, task)
        self.assertEqual(x.admit(other), "ok")
        self.assertEqual(x.send("direct", other), "accepted")
        final = x.ledger()
        self.assertEqual(final["receipts"], before["receipts"]+1)
        self.assertEqual(final["accepted"], before["accepted"]+1)
        self.assertEqual(final["outbound"], 1)
        self.assertEqual(final["billing"], before["billing"])
        self.assertEqual(final["batches"], before["batches"])


class InstalledHold(unittest.TestCase):
    def test_due_held_head(self):
        x = self.runbook
        x.kill_chart(0, "after")
        first, = x.sweep()
        self.assertEqual(x.admit(first), "ok")
        x.fence("direct")
        x.hold(first)
        self.assertEqual(x.compare(), "ok")
        self.assertEqual(x.resume("approver"), "ok")
        self.assertEqual(x.blocked(first), "denied")
        x.kill_chart(1, "after")
        waiting, second = x.sweep()
        self.assertEqual(waiting, first)
        before = x.ledger()
        self.assertEqual(x.admit(second), "ok")
        self.assertEqual(x.send("direct", second), "accepted")
        after = x.ledger()
        self.assertEqual(after["receipts"], before["receipts"]+1)
        self.assertEqual(after["accepted"], before["accepted"]+1)
        self.assertEqual(after["billing"], before["billing"])
        self.assertEqual(after["batches"], before["batches"])
        self.assertEqual(x.sweep(), [first])
        self.assertEqual(x.status()["held"], 1)
        self.assertEqual(x.blocked(first), "denied")
        x.fence("hub")
        self.assertEqual(x.compare(), "ok")
        self.assertEqual(x.resume("approver"), "ok")
        self.assertEqual(x.status()["held"], 1)
