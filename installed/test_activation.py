"""Assertions run beside the real Rust process and administration browser."""
from test_administration import command
from test_exchange import CAPS, EVENT, READ, request, STATUS
from scenarios import approval


class Activation:
    def test_current_eligibility(self):
        self.assertEqual(self.p.api("publisher", CAPS), (404, None))
        self.activate()
        for role, direction in (("publisher", "outbound"), ("recipient", "inbound")):
            code, capabilities = self.p.api(role, CAPS)
            self.assertEqual(code, 200)
            self.assertEqual(capabilities["direction"], direction)
            self.assertEqual(capabilities["mapping_pin"], self.b.binding["mapping_pin"])
            self.assertEqual(self.q.api(role, CAPS), (404, None))

    def test_activation(self):
        self.assertEqual(self.observe()["state"], "disabled")
        self.login(0)
        self.assertEqual(self.screen("review", 0), self.observe())
        draft = self.screen("draft", 0)
        self.assertEqual(draft, self.observe())
        self.assertEqual((draft["state"], draft["source"], draft["destination"]),
                         ("draft", False, False))
        self.login(1)
        self.assertEqual(self.screen("review", 1), draft)
        self.screen("disabled", 1, target="publish")
        self.inactive()
        first = self.decide("source", "grant")
        self.assertTrue(first["source"])
        self.assertFalse(first["destination"])
        self.assertEqual(first["revision"], draft["revision"] + 1)
        self.assertEqual(first["digest"], draft["digest"])
        self.inactive()
        both = self.decide("destination", "grant")
        self.assertTrue(both["source"] and both["destination"])
        self.assertEqual(both["revision"], first["revision"] + 1)
        self.assertEqual(both["digest"], draft["digest"])
        self.assertEqual(both["state"], "draft")
        self.denied(0, operation="publish", **approval(both))
        self.assertEqual(self.observe(), both)
        self.inactive()
        self.assertEqual(self.screen("review", 1), both)
        self.assertEqual(self.screen("publish", 1), self.observe())
        self.assertEqual(self.observe()["state"], "active")
        self.assertEqual(self.observe(self.q)["state"], "disabled")
        self.assertEqual(self.journal(), (0, 0))

    def inactive(self):
        event = self.b.probe()
        self.assertEqual(self.p.api("publisher", EVENT, event), (404, None))
        self.assertEqual(self.p.api("recipient", READ, request(event)), (404, None))
        self.assertEqual(self.journal(), (0, 0))

    def test_foreign_relationship(self):
        self.activate()
        event = self.q.adapter.probe()
        for field in ("tenant_id", "destination_id", "link_id", "route_id", "source_id", "purpose"):
            with self.subTest(field=field):
                wrong = self.b.probe()
                wrong[field] = event[field] if field != "purpose" else "other"
                result = self.p.api("publisher", EVENT, wrong)
                self.assertIn(result[0], (404, 422))
                self.assertIsNone(result[1])
        self.assertEqual(self.p.api("recipient", READ, request(event)), (404, None))
        self.assertEqual(self.p.api("publisher", STATUS+event["delivery_id"]), (404, None))
        self.assertEqual(self.observe(self.q)["state"], "disabled")
        self.assertEqual(self.journal(), (0, 0))


    def activate_other(self):
        revision = self.observe(self.q)
        for role, op in (("editor", "draft"), ("publisher", "grant"),
                         ("recipient", "grant"), ("approver", "publish")):
            status, revision = command(self.q, role, op, revision)
            self.assertEqual(status, 200)
        self.assertEqual(self.observe(self.q)["state"], "active")

    def test_active_foreign(self):
        self.activate()
        self.activate_other()
        event = self.final(0, 16)
        self.deliver(event)
        self.assertEqual(self.review(0, 16, event)["diagnosis_count"], 1)
        self.assertEqual(self.p.api("publisher", STATUS+event["delivery_id"])[0], 200)
        baseline = self.ledger(0), self.ledger(1), self.journal(), self.journal(self.q)
        self.assertEqual(self.q.api("publisher", CAPS)[0], 200)
        self.assertEqual(self.q.api("publisher", STATUS+event["delivery_id"]), (404, None))
        self.assertEqual(self.q.api("recipient", READ, request(event)), (404, None))
        self.assertEqual(self.q.api("publisher", EVENT, event), (422, None))
        self.assertEqual(self.q.api("publisher", EVENT, event | self.bindings[1]), (422, None))
        self.assertEqual(baseline, (self.ledger(0), self.ledger(1), self.journal(), self.journal(self.q)))
