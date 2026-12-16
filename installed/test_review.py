"""Exercise installed reviews and compare independent versions, never export facts."""
from test_exchange import READ, request


class Review:
    def test_current_facts(self):
        self.activate()
        results = []
        for pair in (2, 0):
            initial = self.ledger(pair)
            event = self.final(pair, 4)
            self.apply(pair, event)
            first = self.review(pair, 4, event)
            self.assertEqual(first["diagnosis_count"], 1)
            self.assertEqual(self.status(pair, 4, first), "unchanged")
            correction = self.correct(pair, 4)
            self.assertCountEqual(correction["change"]["previous"], event["change"]["targets"])
            self.apply(pair, correction)
            obsolete = self.status(pair, 4, first)
            self.assertEqual(obsolete, "hold_for_review")
            current = self.review(pair, 4, correction)
            self.assertNotEqual(first["revision"], current["revision"])
            self.assertEqual(current["diagnosis_count"], 1)
            self.assertEqual(self.status(pair, 4, current), "unchanged")
            after = self.ledger(pair)
            self.assertEqual(after["evidence"]-initial["evidence"], 4)
            self.assertEqual(after["billing"], initial["billing"])
            self.assertEqual(after["batches"], initial["batches"])
            results.append((first["diagnosis_count"], obsolete, current["diagnosis_count"],
                            self.versions(pair, 4)))
        self.assertEqual(results[0], results[1])
        self.assertEqual(results[0][3], {"retired": 2, "current": 2, "predecessors": 2})
        self.assertEqual(self.p.api("recipient", READ, request(event)), (404, None))
        self.assertEqual(self.p.api("recipient", READ, self.last_request), (404, None))

    def test_stopped_read(self):
        self.activate()
        event = self.final(0, 5)
        self.deliver(event)
        start = self.ledger(0)
        for fault in ("verification", "key", "link", "pause"):
            with self.subTest(fault=fault):
                self.assertIsNone(self.review(0, 5, event, fault=fault))
                self.assertEqual(start["evidence"], self.ledger(0)["evidence"])
                self.assertEqual(self.p.api("recipient", READ, self.last_request), (404, None))

    def test_grant_ends(self):
        self.activate()
        event = self.final(0, 8)
        self.deliver(event)
        before = self.ledger(0)
        self.assertIsNone(self.review(0, 8, event, fault="grant"))
        self.assertEqual(self.observe()["state"], "paused")
        self.assertFalse(self.observe()["destination"])
        self.assertEqual(before["evidence"], self.ledger(0)["evidence"])

    def test_x_missing_predecessor(self):
        self.activate()
        final = self.final(0, 6)
        self.interrupt(final)
        correction = self.correct(0, 6)
        receipts = self.ledger(0)["receipts"]
        self.assertFalse(self.attempt(correction, fault="gap"))
        self.assertEqual(self.ledger(0)["receipts"], receipts)
        self.assertEqual(self.p.api("recipient", READ, request(correction)), (404, None))
        other = self.final(0, 7)
        self.deliver(other)
        self.assertEqual(self.review(0, 7, other)["diagnosis_count"], 1)


    def test_after_response(self):
        self.activate()
        event = self.final(0, 14)
        self.deliver(event)
        before = self.ledger(0)
        for fault in ("late_link", "late_pause"):
            self.assertIsNone(self.review(0, 14, event, fault=fault))
            self.assertEqual(self.ledger(0), before)
        self.assertEqual(self.observe()["state"], "paused")
