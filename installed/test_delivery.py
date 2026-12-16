"""Installed source, practice and journal checks. Require independent observations."""
from test_exchange import EVENT, STATUS


class Delivery:
    def test_atomic_final(self):
        self.activate()
        baseline = self.ledger(0)
        self.assertEqual(self.journal(), (0, 0))
        self.assertTrue(self.rollback(0, 0))
        self.assertEqual(self.ledger(0), baseline)
        self.assertEqual(self.journal(), (0, 0))
        event = self.final(0, 0)
        pending = self.ledger(0)
        self.assertEqual(pending["events"], baseline["events"]+1)
        self.assertEqual(pending["receipts"], baseline["receipts"])
        self.assertEqual(pending["outbound"], 1)
        self.assertEqual(self.journal(), (0, 0))
        self.deliver(event)
        settled = self.ledger(0)
        self.assertEqual(settled["accepted"], baseline["accepted"]+1)
        self.assertEqual(settled["outbound"], 0)
        self.assertEqual(settled["receipts"], baseline["receipts"]+1)
        self.assertEqual(settled["billing"], baseline["billing"])
        self.assertEqual(self.journal(), (1, 1))

    def test_lost_reply(self):
        self.activate()
        original = self.ledger(0)
        event = self.final(0, 1)
        self.deliver(event, fault="lost")
        self.assertEqual(self.b.sends, 1)
        self.assertEqual(self.b.lookups, 1)
        after = self.ledger(0)
        self.assertEqual(after["receipts"], original["receipts"]+1)
        self.assertEqual(after["accepted"], original["accepted"]+1)
        self.assertEqual(self.journal(), (1, 1))
        key = event["delivery_id"]
        self.assertEqual(self.p.api("publisher", STATUS+key)[1]["state"], "acknowledged")
        self.assertIn(self.p.api("publisher", EVENT, dict(event, encounter_ref=event["message_id"]))[0],
                      (409, 422))
        self.assertEqual(after, self.ledger(0))

    def test_y_unproven(self):
        self.activate()
        before = self.ledger(0)
        event = self.final(0, 3)
        self.assertFalse(self.attempt(event, fault="unproven"))
        held = self.ledger(0)
        self.assertEqual(held["receipts"], before["receipts"]+1)
        self.assertEqual(held["accepted"], before["accepted"])
        self.assertEqual(held["outbound"], before["outbound"]+1)
        self.assertEqual(self.b.sends, 1)
        self.assertEqual(self.journal(), (1, 0))

    def test_z_no_shortcut(self):
        self.activate()
        event = self.final(0, 2)
        active = self.ledger(0)
        self.p.proc.terminate()
        self.p.proc.wait(timeout=5)
        self.assertFalse(self.attempt(event))
        held = self.ledger(0)
        self.assertEqual(held["outbound"], active["outbound"])
        self.assertEqual(held["receipts"], active["receipts"])
        self.assertEqual(self.b.sends, 0)
        control = self.ledger(2)
        self.direct(2)
        self.assertEqual(self.ledger(2)["receipts"], control["receipts"]+1)
        self.assertEqual(self.ledger(0), held)
