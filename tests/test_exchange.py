"""Black-box v1 tests. Only the trusted peer boundary is a fixture here."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import ssl
import unittest
from uuid import uuid4

EVENT = "/v1/events"
RECEIPT = "/v1/receipts"
READ = "/v1/facts/read"
CAPS = "/v1/capabilities"
STATUS = "/v1/deliveries/"
FACTS = "716d24015cb1a25455241f54681435ee1b79bad0bc028c3438e1710b4317da73"
LINK = "82d87592de7101a5aa0ac4a4c926a4c5ebced906f48508ca4961685905f600a3"
MAPPING = "b29b3169874e0e5a372c8af6e90874ef360c635d81a443667d8891a5ee01168b"


def uid():
    return str(uuid4())


def digest(event):
    return sha256(json.dumps(event, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def request(event, nonce=None):
    return dict(route_id=event["route_id"], delivery_id=event["delivery_id"],
                encounter_ref=event["encounter_ref"], link_id=event["link_id"],
                purpose="billing", event_sha256=digest(event), request_id=nonce or uid())


def proof(event, status="accepted"):
    action = dict(final="read_final_facts", correction="read_corrected_facts",
                  withdrawal="review_withdrawal")[event["change"]["type"]]
    return dict(route_id=event["route_id"], delivery_id=event["delivery_id"],
                recipient_id=event["destination_id"], event_sha256=digest(event),
                action=action, status=status)


class Boundary:
    def __init__(self):
        self.binding = dict(tenant_id=uid(), route_id=uid(), source_id=uid(), destination_id=uid(),
                            link_id=uid(), purpose="billing", profile="openchart-billing-v1",
                            facts_pin=FACTS, link_pin=LINK, mapping_pin=MAPPING)
        self.encounter, self.ref = uid(), uid()
        self.items, self.acks = {}, {}
        self.dispatches = self.reads = 0
        self.access = self.verified = True
        self.disposition = "accepted"

    def event(self, kind="final"):
        old = dict(kind="Condition", ref=self.ref, version=1)
        new = dict(old, version=2)
        change = dict(type=kind, targets=[old if kind == "final" else new])
        if kind == "correction":
            change["previous"] = [old]
        if kind == "withdrawal":
            change["reason"] = "withdrawn"
        e = dict(self.binding, encounter_ref=self.encounter, source_event_id=uid(),
                 message_id=uid(), delivery_id=uid(), change=change)
        self.items[e["delivery_id"]] = dict(sequence=len(self.items) + 1, event=deepcopy(e))
        return e

    def call(self, op, id, request_id=None):
        if op in ("grant", "release"):
            return self.access
        if op == "verify":
            return self.items.get(id) if self.verified else None
        if op == "dispatch":
            self.dispatches += 1
            self.acks[id] = proof(self.items[id]["event"], self.disposition)
            return self.acks[id]
        if op == "read":
            self.reads += 1
            return dict(request_id=request_id, packet="aabb")
        raise ValueError


class Protocol(unittest.TestCase):
    def setUp(self):
        self.assertTrue(Path("/suite/exchange").is_file(), "missing running v1 service")
        from pilot import Pilot
        self.b = Boundary()
        self.e = self.b.event()
        self.p = self.enterContext(Pilot(self.b))
        self.api = self.p.api

    def send(self, e):
        self.assertEqual(self.api("publisher", EVENT, e), (202, {"delivery_id": e["delivery_id"]}))

    def accept(self, e):
        self.send(e)
        self.assertEqual(self.api("recipient", RECEIPT, proof(e)), (204, None))

    def test_authenticated_scoped_discovery(self):
        with self.assertRaises((ssl.SSLError, ConnectionError, OSError)):
            self.api(None, CAPS)
        self.assertEqual(self.api("outsider", CAPS)[0], 401)
        for who, direction, ops in (("publisher", "outbound", ["events", "status", "capabilities"]),
                                    ("recipient", "inbound", ["receipts", "facts/read", "status", "capabilities"])):
            self.assertEqual(self.api(who, CAPS), (200, dict(profile=self.e["profile"],
                              direction=direction, operations=ops, mapping_pin=MAPPING)))
        self.b.access = False
        self.assertEqual(self.api("publisher", CAPS)[0], 404)

    def test_post_commit_identity_and_scope(self):
        e = self.e
        self.assertEqual(self.api("recipient", EVENT, e)[0], 404)
        self.send(e)
        self.send(e)
        self.assertEqual(self.b.dispatches, 1)
        self.assertEqual(self.api("publisher", EVENT, dict(e, message_id=uid()))[0], 409)
        path = STATUS + e["delivery_id"]
        self.assertEqual(self.api("worker", path), self.api("worker", STATUS + uid()))
        self.assertEqual(self.api("worker", path)[0], 404)
        for who in ("publisher", "recipient"):
            self.assertEqual(self.api(who, path), (200, dict(delivery_id=e["delivery_id"], state="leased")))
        self.b.access = False
        self.assertEqual(self.api("recipient", path), self.api("recipient", STATUS + uid()))

    def test_closed_wire_and_formats(self):
        e = self.e
        encoded = json.dumps(e)
        bad = [dict(e, note="extra"), dict(e, change=dict(e["change"], unknown=1)),
               dict(e, delivery_id=e["delivery_id"].replace("-", "")),
               dict(e, encounter_ref="00000000-0000-0000-0000-000000000000"),
               dict(e, profile="legacy"), dict(e, facts_pin=LINK), dict(e, mapping_pin="0"*64),
               dict(e, link_pin=FACTS), b"{" + b"x"*65536, b"{}{}",
               encoded.replace('"version": 1', '"version": 1, "version": 1').encode(),
               encoded.replace('"purpose":', '"purpose":"billing","purpose":').encode()]
        for value in bad:
            self.assertEqual(self.api("publisher", EVENT, value)[0], 422)
        self.assertEqual(self.b.dispatches, 0)
        self.assertEqual(self.api("publisher", STATUS + e["delivery_id"])[0], 404)

    def test_invalid_framing(self):
        for header in (b"Content-Length: 1", b"Transfer-Encoding: chunked", b"Bad Header: bad",
                       b"X-Long: "+b"x"*8200):
            self.assertEqual(self.api("publisher", EVENT, self.e, header)[0], 422)
        self.assertEqual(self.b.dispatches, 0)

    def historical(self, acknowledged=True):
        if acknowledged:
            self.accept(self.e)
        else:
            self.send(self.e)
        event = self.b.event("withdrawal")
        event["change"]["targets"] = deepcopy(self.e["change"]["targets"])
        self.b.items[event["delivery_id"]]["event"] = deepcopy(event)
        grant = dict(original=self.e["delivery_id"], withdrawal=event["delivery_id"],
                     source_event=event["source_event_id"], message=event["message_id"])
        backend = self.b.call

        def limited(op, id, request_id=None):
            if op == "grant":
                if id == self.e["route_id"]:
                    return grant
                return id == grant["withdrawal"]
            return backend(op, id, request_id)

        self.b.call = limited
        return event, grant

    def test_ended_relationship(self):
        event, grant = self.historical()
        self.accept(event)
        self.assertEqual(self.b.dispatches, 2)
        for row in (self.e, event):
            self.assertEqual(self.api("recipient", READ, request(row)), (404, None))
            self.assertEqual(self.api("publisher", STATUS + row["delivery_id"]), (404, None))
        self.assertEqual(self.api("publisher", CAPS), (404, None))
        self.assertEqual(self.api("publisher", EVENT, self.e), (404, None))
        self.assertEqual(self.b.reads, 0)
        grant["original"] = uid()
        self.assertEqual(self.api("publisher", EVENT, event), (404, None))
        self.assertEqual(self.b.dispatches, 2)

    def test_ended_scope_precedes_verification(self):
        withdrawal, _ = self.historical()
        checked = []
        backend = self.b.call

        def observe(op, id, request_id=None):
            if op == "verify":
                checked.append(id)
            return backend(op, id, request_id)

        self.b.call = observe
        outside = [self.e, {**self.e, "message_id": uid()}, {**self.e, "delivery_id": uid()},
                   {**withdrawal, "source_event_id": uid()}, {**withdrawal, "message_id": uid()}]
        changed = deepcopy(withdrawal)
        changed["change"]["targets"][0]["version"] += 1
        responses = [self.api("publisher", EVENT, row) for row in [*outside, changed]]
        self.assertEqual(responses, [(404, None)] * (len(outside) + 1))
        self.assertEqual(checked, [])
        self.assertEqual(self.b.dispatches, 1)
        self.accept(withdrawal)
        self.assertEqual(self.b.dispatches, 2)

    def test_unconfirmed_original(self):
        event, _ = self.historical(acknowledged=False)
        self.assertEqual(self.api("publisher", EVENT, event), (404, None))
        self.assertEqual(self.b.dispatches, 1)

    def test_historical_grant_binds_both_identities(self):
        event, _ = self.historical()
        for field in ("source_event_id", "message_id"):
            wrong = dict(event, **{field: uid()})
            self.b.items[event["delivery_id"]]["event"] = deepcopy(wrong)
            self.assertEqual(self.api("publisher", EVENT, wrong), (404, None))
        self.assertEqual(self.b.dispatches, 1)

    def test_wrong_historical_target(self):
        event, grant = self.historical()
        event["change"]["targets"][0]["version"] += 1
        self.b.items[event["delivery_id"]]["event"] = deepcopy(event)
        self.assertEqual(self.api("publisher", EVENT, event), (404, None))
        grant["withdrawal"] = uid()
        self.assertEqual(self.api("publisher", EVENT, event), (404, None))
        self.assertEqual(self.b.dispatches, 1)

    def test_no_admission_without_verifier(self):
        self.b.verified = False
        self.assertEqual(self.api("publisher", EVENT, self.e)[0], 422)
        self.assertEqual(self.b.dispatches, 0)

    def test_ack_is_durable_and_action_specific(self):
        e = self.e
        self.send(e)
        a = proof(e)
        self.assertEqual(self.api("publisher", RECEIPT, a)[0], 404)
        for bad in (dict(a, action="read_corrected_facts"), dict(a, recipient_id=uid()),
                    dict(a, event_sha256="0"*64), dict(a, status="retry"),
                    dict(a, status="reconcile"), dict(a, extra=True)):
            self.assertEqual(self.api("recipient", RECEIPT, bad)[0], 422)
        self.assertEqual(self.api("recipient", READ, request(e))[0], 404)
        for _ in range(2):
            self.assertEqual(self.api("recipient", RECEIPT, a), (204, None))
            self.assertEqual(self.api("publisher", STATUS + e["delivery_id"])[1]["state"], "acknowledged")
        self.assertEqual(self.b.dispatches, 1)

    def held(self, kind, allowed, refused):
        self.accept(self.e)
        if kind == "withdrawal":
            self.accept(self.b.event("correction"))
        e = self.b.event(kind)
        self.b.disposition = allowed
        self.send(e)
        for status in ("accepted", refused):
            self.assertEqual(self.api("recipient", RECEIPT, proof(e, status))[0], 422)
        self.assertEqual(self.api("recipient", RECEIPT, proof(e, allowed))[0], 204)
        self.assertEqual(self.api("recipient", STATUS + e["delivery_id"])[1]["state"], "held")
        self.assertEqual(self.api("recipient", READ, request(e))[0], 404)

    def test_pending_correction_only(self):
        self.held("correction", "retry", "reconcile")

    def test_unresolved_withdrawal_only(self):
        self.held("withdrawal", "reconcile", "retry")

    def test_bound_request_consumed_once(self):
        self.accept(self.e)
        q = request(self.e)
        self.assertEqual(self.api("publisher", READ, q)[0], 404)
        for field in ("route_id", "link_id", "encounter_ref", "delivery_id", "event_sha256",
                      "purpose", "extra", "request_id"):
            val = "0"*64 if field == "event_sha256" else uid()
            if field == "request_id":
                val = val.upper().replace("-", "")
            self.assertIn(self.api("recipient", READ, dict(q, **{field: val}))[0], (404, 422))
        self.assertEqual(self.b.reads, 0)
        self.assertEqual(self.api("recipient", READ, q), (200, dict(request_id=q["request_id"], packet="aabb")))
        self.assertEqual(self.api("recipient", READ, q), (404, None))
        self.assertEqual(self.b.reads, 1)

    def test_lose_authority_after_fetch(self):
        self.accept(self.e)
        original = self.b.call

        def revoke(**args):
            reply = original(**args)
            if args["op"] == "read":
                self.b.access = False
            return reply

        self.b.call = revoke
        q = request(self.e)
        self.assertEqual(self.api("recipient", READ, q), (404, None))
        self.assertEqual(self.b.reads, 1)
        self.b.access = True
        self.assertEqual(self.api("recipient", READ, q), (404, None))

    def test_old_ack_does_not_authorize(self):
        self.accept(self.e)
        corrected = self.b.event("correction")
        self.send(corrected)
        self.assertEqual(self.api("recipient", READ, request(self.e)), (404, None))
        self.assertEqual(self.api("recipient", RECEIPT, proof(corrected))[0], 204)
        withdrawal = self.b.event("withdrawal")
        self.accept(withdrawal)
        for e in (self.e, corrected, withdrawal):
            self.assertEqual(self.api("recipient", READ, request(e)), (404, None))
        self.assertEqual(self.b.reads, 0)

    def test_discovery_and_status_recheck_grant(self):
        self.accept(self.e)
        original = self.b.call
        for path in (STATUS + self.e["delivery_id"], CAPS):
            checks = []

            def deny_on_release(**args):
                if args["op"] == "grant":
                    checks.append(True)
                    return len(checks) == 1
                return original(**args)

            self.b.call = deny_on_release
            with self.subTest(discovery=path == CAPS):
                self.assertEqual(self.api("recipient", path), (404, None))

    def test_recover_native_commit_with_lost_answer(self):
        original = self.b.call

        def lost(**args):
            if args["op"] == "lookup":
                return self.b.acks.get(args["id"])
            result = original(**args)
            return None if args["op"] == "dispatch" else result

        self.b.call = lost
        self.assertIn(self.api("publisher", EVENT, self.e)[0], (202, 503))
        self.send(self.e)
        self.assertEqual(self.api("recipient", RECEIPT, proof(self.e)), (204, None))
        self.assertEqual(self.b.dispatches, 1)

    def test_timeout_cannot_dispatch(self):
        import time
        original = self.b.call

        def late(**args):
            if args["op"] == "verify":
                time.sleep(3.3)
            return original(**args)

        self.b.call = late
        try:
            self.api("publisher", EVENT, self.e)
        except OSError:
            pass
        time.sleep(0.7)
        self.assertEqual(self.b.dispatches, 0)
        self.assertIsNotNone(self.p.proc.poll())

    def test_validate_formats_before_lookup(self):
        self.accept(self.e)
        nil = "00000000-0000-0000-0000-000000000000"
        for delivery in (self.e["delivery_id"], uid()):
            for path, data in [(RECEIPT, proof(self.e)), (READ, request(self.e))]:
                data["delivery_id"] = delivery
                for invalid in (dict(data, route_id=nil), dict(data, event_sha256="A"*64)):
                    self.assertEqual(self.api("recipient", path, invalid), (422, None))
        self.assertEqual(self.b.reads, 0)

    def test_disputed_binding_blocks_current_read(self):
        self.accept(self.e)
        altered = dict(self.e, message_id=uid())
        self.b.items[altered["delivery_id"]]["event"] = altered
        self.assertEqual(self.api("publisher", EVENT, altered)[0], 409)
        self.assertEqual(self.api("recipient", READ, request(self.e)), (404, None))

    def test_disputed_ancestor_blocks_replacement_read(self):
        self.accept(self.e)
        corrected = self.b.event("correction")
        self.accept(corrected)
        altered = dict(self.e, message_id=uid())
        self.b.items[altered["delivery_id"]]["event"] = altered
        self.assertEqual(self.api("publisher", EVENT, altered)[0], 409)
        self.assertEqual(self.api("recipient", READ, request(corrected)), (404, None))
        self.assertEqual(self.b.reads, 0)

    def test_ack_wakes_waiting_successor(self):
        self.send(self.e)
        corrected = self.b.event("correction")
        self.send(corrected)
        self.assertEqual(self.b.dispatches, 1)
        for _ in range(2):
            self.assertEqual(self.api("recipient", RECEIPT, proof(self.e)), (204, None))
        self.assertEqual(self.b.dispatches, 2)
        self.assertEqual(self.api("recipient", RECEIPT, proof(corrected)), (204, None))

    def test_process_is_required(self):
        self.p.stop()
        with self.assertRaises((ConnectionError, OSError)):
            self.api("recipient", CAPS)
