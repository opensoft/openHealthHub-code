"""Additional acceptance requiring the pinned private peers in an isolated run."""
from contextlib import closing
from copy import deepcopy
from pathlib import Path
import sqlite3
import unittest

from test_exchange import EVENT, READ, RECEIPT, STATUS, proof, request, uid


class Native(unittest.TestCase):
    def setUp(self):
        self.assertTrue(Path("/suite/exchange").is_file(), "missing running v1 service")
        self.assertTrue(Path("/tests/native.py").is_file(), "missing live pair adapter")
        import native
        self.n = native
        self.direct = self.enterContext(native.Pair())
        self.hub = self.enterContext(native.Pair())
        native.independent(self.direct, self.hub)

    def start(self):
        from pilot import Pilot
        self.hub.pilot = self.enterContext(Pilot(self.hub))
        return self.hub.pilot.api

    def counts(self, pair):
        with closing(sqlite3.connect(pair.peer.practice_db)) as db:
            return tuple(db.execute(f"SELECT count(*) FROM {name}").fetchone()[0] for name in
                         ("receipts", "pending_deliveries", "pending_edges", "unresolved_withdrawals", "pending"))

    def journey(self, pair):
        practice = pair.peer.practice
        decisions = []
        initial = pair.send("final")
        first = pair.visit(initial)
        self.assertTrue(first.diagnoses == ("E11.9",))
        self.assertEqual(practice.review_action(first.revision), "unchanged")
        decisions.append(practice.review_action(first.revision))
        correction = pair.send("correction")
        self.assertEqual(correction["change"]["previous"], initial["change"]["targets"])
        before, after = initial["change"]["targets"][0], correction["change"]["targets"][0]
        self.assertEqual(dict(before, version=2), after)
        self.assertEqual(before["version"], 1)
        self.assertFalse(practice.eligible(pair.current))
        self.assertTrue(practice.affected_revisions(pair.peer.condition) == [first.revision])
        decisions.extend([practice.review_action(first.revision),
                          practice.review_action(first.revision, submitted=True)])
        if pair.pilot:
            self.assertEqual(pair.pilot.api("recipient", READ, request(initial)), (404, None))
        second = pair.visit(correction)
        self.assertTrue(second.revision != first.revision and second.diagnoses == ("Z23",))
        decisions.append(practice.review_action(second.revision))
        withdrawn = pair.send("withdrawal")
        self.assertEqual(withdrawn["change"]["targets"], correction["change"]["targets"])
        self.assertFalse(practice.eligible(pair.current))
        decisions.extend([practice.review_action(second.revision),
                          practice.review_action(second.revision, submitted=True)])
        self.assertEqual(decisions, ["unchanged", "hold_for_review", "review_correction_or_void",
                                     "unchanged", "hold_for_review", "review_correction_or_void"])
        self.assertEqual(len({e["delivery_id"] for e in [initial, correction, withdrawn]}), 3)
        if pair.pilot:
            for e in [initial, correction, withdrawn]:
                self.assertEqual(pair.pilot.api("recipient", READ, request(e)), (404, None))
                self.assertEqual(pair.pilot.api("publisher", STATUS + e["delivery_id"])[1]["state"],
                                 "acknowledged")
            self.assertEqual(pair.dispatches, 3)
            self.assertEqual(pair.reads, 2)
        else:
            with self.assertRaises(self.n.qa.Refused):
                pair.peer.visit()
        self.assertEqual(self.counts(pair), (3, 0, 0, 0, 0))
        self.assertEqual(len(pair.acks), 3)
        self.assertTrue(all(a["status"] == "accepted" for a in pair.acks.values()))
        return decisions

    def test_independent_native_journeys(self):
        self.start()
        self.assertEqual(self.journey(self.direct), self.journey(self.hub))

    def test_reject_shared_trust_or_ledger(self):
        for attr in ("practice_db", "chart_db"):
            prior = getattr(self.hub.peer, attr)
            setattr(self.hub.peer, attr, getattr(self.direct.peer, attr))
            with self.assertRaises(ValueError):
                self.n.independent(self.direct, self.hub)
            setattr(self.hub.peer, attr, prior)
        self.hub.peer.config["key"] = self.direct.peer.config["key"]
        with self.assertRaises(ValueError):
            self.n.independent(self.direct, self.hub)

    def test_reject_drift_and_external_address(self):
        from pilot import loopback
        for host in ["localhost", "192.0.2.1", "::", "0.0.0.0"]:
            with self.assertRaises(ValueError):
                loopback(host)
        with self.assertRaises(ValueError):
            self.n.check_pins(b"{}", self.n.MAPPING_BYTES)
        with self.assertRaises(ValueError):
            self.n.check_pins(self.n.LOCK_BYTES, self.n.MAPPING_BYTES + b" ")

    def test_bad_native_signature(self):
        api = self.start()
        event = self.hub.publish("final")
        key = event["delivery_id"]
        self.hub.packets[key] += b"!"
        self.assertEqual(api("publisher", EVENT, event)[0], 422)
        self.assertEqual(api("publisher", STATUS + key)[0], 404)
        self.assertEqual(self.counts(self.hub)[0], 0)

    def test_finality_and_confirmation(self):
        self.start()
        e = self.hub.send("final")
        self.hub.peer.confirmed = False
        with self.assertRaises(self.n.qa.Refused):
            self.hub.visit(e)
        self.hub.peer.confirmed = True
        self.hub.peer.payload["documentation_final"]["final"] = False
        with self.assertRaises(self.n.qa.Refused):
            self.hub.visit(e)
        self.assertEqual(self.counts(self.hub)[-1], 0)

    def test_native_version_drift(self):
        self.start()
        e = self.hub.send("final")
        self.hub.peer.payload["encounter"]["version"] += 1
        with self.assertRaises(self.n.qa.Refused):
            self.hub.visit(e)

    def test_receiver_revision_drift(self):
        self.start()
        e = self.hub.send("final")
        original = self.hub.peer.read

        def change_review(packet):
            result = original(packet)
            self.hub.revision = uid()
            return result

        self.hub.peer.read = change_review
        with self.assertRaises(self.n.qa.Refused):
            self.hub.visit(e)
        with closing(sqlite3.connect(self.hub.peer.practice_db)) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM evidence").fetchone()[0], 0)

    def test_stale_signed_response(self):
        self.start()
        e = self.hub.send("final")
        original = self.hub.peer.read
        replies = []
        self.hub.peer.read = lambda packet: replies.append(original(packet)) or replies[-1]
        self.hub.visit(e)
        self.hub.peer.read = lambda packet: replies[0]
        with self.assertRaises(self.n.qa.Refused):
            self.hub.visit(e)
