"""Site-side observers. Native packets remain on the chart and practice path."""
from base64 import b64decode
from contextlib import contextmanager
import json
from uuid import UUID, uuid4

import frappe
from frappe.utils.password import decrypt

from fixture import check
from fresh import Fresh
from ended import Ended
from observer import confirmed, opaque
from siteio import Endpoint, packet


@contextmanager
def reading():
    frappe.db.rollback()
    try:
        frappe.db.sql("START TRANSACTION READ ONLY")
        yield frappe.db.sql
    finally:
        frappe.db.rollback()


def snapshot(encounter):
    diagnosis = {"id": encounter+"-DX", "version": 1, "category": "encounter-diagnosis", "rank": 1,
                     "encounter_ref": encounter,
                     "code": {"system": "http://hl7.org/fhir/sid/icd-10-cm", "code": "I10"}}
    return {"result": "facts", "confirm_all_diagnoses": True, "conditions": [diagnosis],
                "encounter": {"id": encounter, "version": 1, "status": "finished",
                               "period": {"start": "2026-12-12T10:00:00Z"}}}


class Transactions(Fresh, Ended):
    def __init__(self, peer):
        self.peer = peer
        self.publication = None
        self.in_flight = None
        self.endpoint = Endpoint(peer)
        self.channel = peer.module("ehr_transport").channel(peer.cfg, peer.uid, "2.0", dispatching=True)
        self.wire = peer.module("ehr_wire")
        self.fingerprint = peer.module("ehr_history").fingerprint
        self.encounters = peer.cfg["links"][peer.uid]["encounters"]

    def ledger(self):
        with reading() as sql:
            if self.peer.role == "practice":
                return {"receipts": sql("SELECT COUNT(*) FROM ehr_receipts")[0][0],
                            "evidence": sql("SELECT COUNT(*) FROM ehr_evidence")[0][0],
                            "billing": sql("SELECT COUNT(*) FROM `tabOpenPractice Billing Case`")[0][0],
                            "batches": sql("SELECT COUNT(*) FROM `tabOpenPractice Claim Batch`")[0][0]}
            return {"events": sql("SELECT COUNT(*) FROM ehr_events")[0][0],
                        "deliveries": sql("SELECT COUNT(*) FROM ehr_deliveries")[0][0],
                        "encounters": sql("SELECT COUNT(*) FROM ehr_encounters")[0][0],
                        "outbound": sql("SELECT COUNT(*) FROM ehr_outbox WHERE envelope IS NOT NULL")[0][0],
                        "accepted": sql("SELECT COUNT(*) FROM ehr_outbox WHERE status='accepted'")[0][0]}

    def sign(self, visit, rollback=False, correction=False):
        check(self.peer.role == "chart")
        encounter = self.encounters[visit]
        event = str(uuid4())
        body = {"encounter": encounter, "event": event, "snapshot": snapshot(encounter)}
        if correction:
            payload = body["snapshot"]
            payload["encounter"]["version"] = 2
            condition = payload["conditions"][0]
            condition["version"] = 2
            condition["code"]["code"] = "Z23"
            condition["supersedes"] = {"resource_type": "Condition", "id": condition["id"], "version": 1}
        if rollback:
            previous = frappe.session.user
            try:
                frappe.set_user(self.peer.actor)
                mid = self.peer.module("ehr_site").sign(**body)
                check(frappe.db.sql("SELECT message_id FROM ehr_outbox WHERE source_event=%s",
                                    (event,)) == ((mid,),))
            finally:
                frappe.db.rollback()
                frappe.set_user(previous)
            return True
        mid = self.endpoint.post("sign", body)
        return self.requested(mid, event, encounter)

    def requested(self, mid, event, encounter):
        item = self.source(mid)
        check(item["source_event_id"] == event and item["message_id"] == mid)
        check(item["encounter_ref"] == self.ref("Encounter", encounter))
        return item

    def ref(self, kind, value):
        return opaque(self.peer.mapping_key, kind, value)

    def pointer(self, target):
        kind = target["resource_type"]
        return {"kind": kind, "ref": self.ref(kind, target["id"]), "version": target["version"]}

    def project(self, message):
        self.channel.validate(message)
        payload = message["payload"]
        kinds = {self.wire.FINAL: "final", self.wire.CORRECT: "correction", self.wire.RETRACT: "withdrawal"}
        targets = [self.pointer(p) for p in payload["resource_refs"]]
        encounter, = [p for p in targets if p["kind"] == "Encounter"]
        mid = str(UUID(message["message_id"]))
        change = {"type": kinds[message["message_type"]], "targets": targets}
        if change["type"] == "withdrawal":
            check(payload.get("retraction_reason") == "withdrawn")
            change["reason"] = payload["retraction_reason"]
        if change["type"] == "correction":
            change["previous"] = [self.pointer(p) for p in payload["supersedes"]]
        return {"message_id": mid, "delivery_id": self.ref("delivery", mid),
                    "encounter_ref": encounter["ref"], "change": change}

    def source(self, mid):
        with reading() as sql:
            rows = sql("""SELECT o.source_event,o.wire_version,o.binding,o.envelope,o.status,
                       d.checksum,o.scope,o.pair FROM ehr_outbox o
                       JOIN ehr_events e ON e.scope=o.scope AND e.source_event=o.source_event
                       AND e.message_id=o.message_id JOIN ehr_deliveries d ON d.scope=e.scope
                       AND d.event=e.source_event AND d.message_id=e.message_id
                       WHERE o.message_id=%s""", (mid,))
            (source, version, digest, envelope, status, checksum, scope, pair), = rows
            check(scope == self.channel.scope and pair == self.peer.gate.pair_id(self.peer.cfg))
            check(version == "2.0" and status in ("ready", "sending"))
            msg = json.loads(decrypt(envelope))
            check(mid == msg["message_id"] and digest == self.peer.gate.binding(self.channel, msg))
            check(checksum == self.fingerprint([scope, self.channel.pin, msg]))
            if self.endpoint.packet:
                check(status == "sending")
                check(self.channel.unpack("notify", packet(self.endpoint.packet)) == msg)
            return dict(self.project(msg), source_event_id=str(UUID(source)))

    def confirm(self, event):
        # This request never calls receive or admission.locked. The latter can
        # commit a staged transition. Read only independently committed rows.
        peer = self.peer
        channel = self.channel
        history = event["change"]["type"] == "withdrawal"
        check(peer.role == "practice")
        check(self.prior(event) if history else peer.authority(event))
        msg = channel.unpack("notify", packet(self.endpoint.packet))
        match = self.project(msg)
        check(all(event[key] == value for key, value in match.items()))
        mid = match["message_id"]
        signed = channel.unpack("receipt/"+mid, b64decode(self.endpoint.answer, validate=True))
        bound = (self.fingerprint([channel.tenant, channel.chart]), mid, peer.gate.binding(channel, msg))
        with reading() as sql:
            stamp = self.receipt(sql, bound, signed, match["change"], history)
            if stamp and signed["action"] == "read_final_facts":
                self.publication = (event, bound, signed, stamp)
            return signed["action"] if stamp else None

    def receipt(self, sql, bound, signed, change, history):
        rows = sql("SELECT issuer,event,content,outcome,accepted FROM ehr_receipts "
                   "WHERE issuer=%s AND event=%s", bound[:2])
        data = [(*row[:3], json.loads(row[3]), row[4]) for row in rows]
        pending = sql("SELECT 1 FROM ehr_pending_deliveries WHERE issuer=%s AND event=%s", bound[:2])
        expired = sql("SELECT 1 FROM ehr_expired_corrections WHERE issuer=%s AND event=%s", bound[:2])
        staged = sql("SELECT 1 FROM ehr_staged WHERE pair=%s", (self.peer.gate.pair_id(self.peer.cfg),))
        required = "revoked" if history else "active"
        ok = confirmed(bound, signed, data, change=change, pending=bool(pending),
                       expired=bool(expired), staged=bool(staged),
                       exact=self.channel.authorize() == required)
        return data[0][4] if ok else None

    def finish(self, answer):
        completed = self.endpoint.finish(answer)
        # A practice review also finishes an HTTP worker, without an outbox.
        if self.peer.role == "chart":
            event, self.in_flight = self.in_flight, None
            check(event is not None)
            if completed == 1:
                with reading() as sql:
                    check(self.chart_accepted(sql, event))
        return completed

    def handle(self, action, data):
        if action in ("end_link", "enable_history", "withdraw", "authorize_history", "prior", "submitted",
                      "preservation", "withdrawn"):
            return getattr(self, action)(**data)
        if action in ("begin_review", "read", "current", "disturb", "history", "status"):
            return getattr(self, action)(**data)
        if action == "ledger":
            return self.ledger()
        if action == "sign":
            return self.sign(**data)
        if action == "source":
            return self.source(**data)
        if action == "start":
            check(self.in_flight is None)
            frame = self.endpoint.start(lambda: self.endpoint.schedule(data["mid"]))
            self.in_flight = self.source(data["mid"])
            return frame
        if action == "receive":
            return self.endpoint.receive(**data)
        if action == "confirm":
            return self.confirm(**data)
        if action == "resolve":
            return self.endpoint.resolve(**data)
        if action == "finish":
            return self.finish(**data)
        raise ValueError("unknown operation")
