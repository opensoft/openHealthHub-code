"""Withdrawal and outage checks on the same installed and authorized pilot."""
from test_administration import command
from observer import preserved
from test_exchange import CAPS, EVENT, READ, STATUS, request


class Withdrawal:
    def revoke_during_dispatch(self, side, visit):
        self.activate()
        event = self.final(0, visit)
        before = self.ledger(0)
        original = self.observe()
        self.assertFalse(self.attempt(event, fault=side))
        paused = self.observe()
        self.assertEqual(paused["state"], "paused")
        self.assertEqual(paused["revision"], original["revision"] + 1)
        self.assertFalse(paused[side])
        self.assertEqual(self.ledger(0), before)
        self.assertEqual(self.b.sends, 0)
        granted = self.decide(side, "grant")
        self.assertEqual(granted["state"], "paused")
        self.assertEqual(self.p.api("publisher", CAPS), (404, None))
        self.assertEqual(self.screen("review", 1), granted)
        self.assertEqual(self.screen("resume", 1), self.observe())
        self.assertEqual(self.observe()["state"], "active")
        self.assertEqual(self.ledger(0), before)

    def test_zb_stop_source(self):
        self.revoke_during_dispatch("source", 9)

    def test_za_stop_destination(self):
        self.revoke_during_dispatch("destination", 10)

    def test_outage(self):
        self.activate()
        self.c.site("stop")
        original = self.final(0, 11)
        self.deliver(original)
        self.assertEqual(self.review(0, 11, original)["diagnosis_count"], 1)
        before = self.ledger(0)
        self.assertIsNone(self.review(0, 11, original, fault="verification"))
        self.assertEqual(command(self.p, "operator", "pause")[0], 200)
        self.assertEqual(self.p.api("publisher", CAPS), (404, None))
        self.assertEqual(self.p.api("recipient", READ, request(original)), (404, None))
        self.assertEqual(self.ledger(0), before)

    def test_zz_historical(self):
        self.activate()
        published = self.final(0, 12)
        self.deliver(published)
        reviewed = self.review(0, 12, published)
        original = self.ledger(0)
        snapshot = self.b.peer("preservation")
        self.end_link()
        self.assertEqual(self.p.api("recipient", READ, request(published)), (404, None))
        self.assertEqual(self.p.api("publisher", STATUS+published["delivery_id"]), (404, None))
        self.assertIsNone(self.withdraw(12, permitted=False))
        self.assertIsNone(self.withdraw(12, permitted=True, wrong=True))
        event = self.withdraw(12, permitted=True)
        self.assertCountEqual(event["change"]["targets"], published["change"]["targets"])
        self.assertEqual(event["change"]["type"], "withdrawal")
        self.assertEqual(event["change"]["reason"], "withdrawn")
        self.assertIsNone(self.history_proof())
        self.assertEqual(self.p.api("publisher", EVENT, event), (404, None))
        self.allow_history(event, published)
        self.assertIsNotNone(self.history_proof())
        self.assertEqual(command(self.p, "operator", "pause")[0], 200)
        self.assertEqual(self.p.api("publisher", EVENT, event), (404, None))
        self.assertEqual(self.screen("review", 1), self.observe())
        self.assertEqual(self.screen("resume", 1)["state"], "active")
        self.deliver(event, fault="history")
        self.assertEqual(self.p.api("recipient", READ, request(event)), (404, None))
        self.assertEqual(self.p.api("publisher", STATUS+event["delivery_id"]), (404, None))
        self.assertEqual(self.status(0, 12, reviewed), "hold_for_review")
        self.assertEqual(self.submitted_advice(reviewed), "review_correction_or_void")
        self.assertEqual(self.b.peer("withdrawn", visit=12)["count"], 2)
        self.assertTrue(preserved(snapshot, self.b.peer("preservation")))
        after = self.ledger(0)
        self.assertEqual(after["receipts"], original["receipts"] + 1)
        self.assertEqual(after["evidence"], original["evidence"])
        self.assertEqual(after["billing"], original["billing"])
        self.assertEqual(after["batches"], original["batches"])


    def test_zc_after_observation(self):
        self.activate()
        event = self.final(0, 15)
        baseline = self.ledger(0)
        self.assertFalse(self.attempt(event, fault="late_revoke"))
        self.assertFalse(self.observe()["source"])
        self.assertEqual(self.observe()["state"], "paused")
        self.assertEqual(self.b.sends, 0)
        self.assertEqual(self.ledger(0), baseline)
