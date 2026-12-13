"""Reference comparison. Run through qualify.py with the isolated, pinned adapters."""
from copy import deepcopy
from hashlib import sha256
import json
import os
from pathlib import Path
import sqlite3
from contextlib import closing
import subprocess
import unittest
from uuid import uuid4

import clinical_facts_qa as qa
from jsonschema import Draft202012Validator, FormatChecker

BASE = Path(os.environ["HUB_CONTRACTS"]) / "v1"
PROFILE = os.environ["HUB_PROFILE"]
MAPPING_BYTES = (BASE / "openchart-mapping.json").read_bytes()
MAP = json.loads(MAPPING_BYTES)


def load_schema(name):
    data = json.loads((BASE / (name + ".schema.json")).read_text())
    Draft202012Validator.check_schema(data)
    return Draft202012Validator(data, format_checker=FormatChecker())


SCHEMA = {key: load_schema(key) for key in ("event", "receipt", "route", "facts-read")}


def ident():
    return str(uuid4())


def digest(event):
    return sha256(json.dumps(event, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()).hexdigest()


def inspect(bundle):
    return subprocess.run([PROFILE], input=json.dumps(bundle), text=True, capture_output=True, timeout=15)


class Projection:
    """Synthetic, test-only crosswalk. A future connector must persist these opaque IDs."""
    def __init__(self, pair):
        self.pair = pair
        self.references = {}
        self.deliveries = {}
        self.binding = dict(tenant_id=ident(), route_id=ident(), source_id=ident(), destination_id=ident(),
                            link_id=pair.server.link, purpose="billing", profile=MAP["profile"],
                            facts_pin=MAP["facts_pin"], link_pin=MAP["link_pin"],
                            mapping_pin=sha256(MAPPING_BYTES).hexdigest())

    def token(self, kind, key):
        return self.references.setdefault((kind, key), ident())

    def pointer(self, item):
        kind = item["resource_type"]
        return dict(kind=kind, ref=self.token(kind, item["id"]), version=item["version"])

    def project(self, source_event, packet, ack):
        pair = self.pair
        msg = pair.client.unpack("notify", packet)
        pair.client.validate(msg)
        mid = msg["message_id"]
        receipt = pair.server.unpack("receipt/" + mid, ack)
        native = msg["payload"]
        change = {"type": MAP["changes"][msg["message_type"]]["type"]}
        for old, new in MAP["pointers"].items():
            if old in native:
                change[new] = native[old] if new == "reason" else [self.pointer(p) for p in native[old]]
        if change["type"] == "withdrawal" and change.get("reason") != "entered_in_error":
            change["reason"] = "withdrawn"
        event = dict(self.binding, source_event_id=source_event, message_id=mid,
                     delivery_id=self.deliveries.setdefault(mid, ident()),
                     encounter_ref=self.token("Encounter", qa.ENC), change=change)
        status = "retry" if receipt.get("retry") else "reconcile" if receipt.get("reconcile") else "accepted"
        result = dict(route_id=event["route_id"], delivery_id=event["delivery_id"],
                      recipient_id=event["destination_id"], event_sha256=digest(event),
                      action=receipt["action"], status=status)
        return dict(route=dict(self.binding, state="pilot", grant="active"), event=event, receipt=result)


class Comparison(unittest.TestCase):
    def pair(self):
        peer = qa.Interoperability("runTest")
        self.addCleanup(peer.doCleanups)
        peer.setUp()
        self.assertEqual(peer.client.version, "2.0")
        self.assertEqual(peer.client.pin, MAP["facts_pin"])
        return peer

    def check(self, bundle):
        for key, value in bundle.items():
            SCHEMA[key].validate(value)
        result = inspect(bundle)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), bundle["receipt"]["status"])

    def scenario(self, peer, project):
        adapter = Projection(peer) if project else None
        evidence = []
        outcomes = []
        peer.payload["conditions"] = peer.payload["conditions"][:1]

        def send(kind, refs, **options):
            source_event = ident()
            packet = peer.chart.notify(kind, refs, event=source_event, **options)
            response = peer.post(packet)
            # Simulate a lost acknowledgement using the exact same committed source identity.
            again = peer.chart.notify(kind, refs, event=source_event, **options)
            self.assertEqual(again, packet)
            self.assertEqual(peer.post(again), response)
            mid = peer.server.unpack("notify", packet)["message_id"]
            action = peer.server.unpack("receipt/" + mid, response)["action"]
            outcomes.append(action)
            if project:
                bundle = adapter.project(source_event, packet, response)
                self.assertEqual(bundle, adapter.project(source_event, again, response))
                self.check(bundle)
                self.assertEqual(bundle["receipt"]["status"], "accepted")
                self.assertEqual(bundle["receipt"]["action"], MAP["changes"][kind]["action"])
                self.assertNotIn(qa.ENC, json.dumps(bundle))
                self.assertNotIn(peer.config["chart_patient"], json.dumps(bundle))
                evidence.append(bundle)

        def read():
            if project:
                e = evidence[-1]["event"]
                SCHEMA["facts-read"].validate(dict(route_id=e["route_id"], delivery_id=e["delivery_id"],
                    encounter_ref=e["encounter_ref"], link_id=e["link_id"], event_sha256=digest(e),
                    request_id=ident(), purpose=e["purpose"]))
                if e["change"]["type"] == "withdrawal":
                    # Exercise the native read to confirm it rejects a stale source snapshot.
                    return peer.visit()

                def checked_exchange(request):
                    query = peer.server.unpack("read", request)
                    response = peer.read(request)
                    answer = peer.client.unpack("response/" + query["nonce"], response)
                    peer.client.validate(answer)
                    self.assertEqual(answer["message_type"], "facts.result")
                    payload = answer["payload"]
                    self.assertTrue(payload["documentation_final"]["final"])
                    pointers = [qa.pointer("Encounter", payload["encounter"])]
                    for name, kind in (("conditions", "Condition"), ("procedures", "Procedure")):
                        pointers.extend(qa.pointer(kind, row) for row in payload.get(name, []))
                    observed = [adapter.pointer(p) for p in pointers]
                    self.assertEqual(e["encounter_ref"], observed[0]["ref"])
                    for expected in e["change"]["targets"]:
                        self.assertIn(expected, observed)
                    return response

                return peer.practice.read(checked_exchange, qa.ENC)
            return peer.visit()

        send(qa.FINAL, [peer.encounter], encounter=qa.ENC)
        before = read()
        self.assertEqual(before.diagnoses, ("E11.9",))
        self.assertEqual(peer.practice.review_action(before.revision), "unchanged")
        outcomes.append(before.diagnoses)
        current = dict(peer.condition, version=2)
        row = peer.payload["conditions"][0]
        row.update(version=2, supersedes=peer.condition)
        row["code"]["code"] = "Z23"
        send(qa.CORRECT, [current], old=[peer.condition], encounter=qa.ENC)
        self.assertFalse(peer.practice.eligible(current))
        self.assertEqual(peer.practice.affected_revisions(peer.condition), [before.revision])
        self.assertEqual(peer.practice.review_action(before.revision), "hold_for_review")
        self.assertEqual(peer.practice.review_action(before.revision, submitted=True), "review_correction_or_void")
        after = read()
        self.assertNotEqual(before.revision, after.revision)
        self.assertEqual(after.diagnoses, ("Z23",))
        self.assertEqual(peer.practice.review_action(after.revision), "unchanged")
        outcomes.append(after.diagnoses)
        send(qa.RETRACT, [current], reason="withdrawn")
        self.assertFalse(peer.practice.eligible(current))
        self.assertEqual(peer.practice.review_action(after.revision), "hold_for_review")
        with self.assertRaises(qa.Refused):
            read()
        with closing(sqlite3.connect(peer.practice_db)) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM receipts").fetchone()[0], 3)
            self.assertEqual(db.execute("SELECT count(*) FROM pending_deliveries").fetchone()[0], 0)
        if project:
            self.assertEqual(len({b["event"]["delivery_id"] for b in evidence}), 3)
            self.assertEqual(evidence[1]["event"]["change"]["targets"], evidence[2]["event"]["change"]["targets"])
        return outcomes

    def test_two_independent_pairs_same_outcomes(self):
        direct, candidate = self.pair(), self.pair()
        self.assertNotEqual(direct.server.link, candidate.server.link)
        self.assertNotEqual(direct.practice_db, candidate.practice_db)
        self.assertEqual(self.scenario(direct, False), self.scenario(candidate, True))

    def test_reject_mixed_peer_or_receipt(self):
        peer = self.pair()
        event = ident()
        packet = peer.chart.notify(qa.FINAL, [peer.encounter], encounter=qa.ENC, event=event)
        ack = peer.post(packet)
        adapter = Projection(peer)
        other = self.pair()
        with self.assertRaises(qa.Refused):
            Projection(other).project(event, packet, ack)
        with self.assertRaises(qa.ChartError):
            adapter.project(event, packet, peer.server.pack("receipt/" + ident(), {}))

    def test_patient_link_revocation_is_a_distinct_contract(self):
        package = Path(qa.__file__).resolve().parents[2] / "open_chart/ehr_contracts"
        schema = json.loads((package / "openpractice-ehr-patient-link-1.0.schema.json").read_bytes())
        validate_link = Draft202012Validator(schema, format_checker=FormatChecker())
        peer = self.pair()
        revoke = dict(contract="openpractice-ehr-patient-link", contract_version="1.0",
                      message_id=ident(), issuer=peer.client.practice, issued_at="2026-12-13T12:00:00Z",
                      message_type="link.revoked", link_id=peer.client.link, subject=peer.client.subject,
                      payload=dict(reason="peer_request", revoked_by="synthetic-operator"))
        validate_link.validate(revoke)
        ack = dict(revoke, message_id=ident(), issuer=peer.client.chart, message_type="message.ack",
                   payload=dict(acked_message_id=revoke["message_id"], result="received"))
        validate_link.validate(ack)
        self.assertFalse(validate_link.is_valid(dict(revoke, contract_version="2.0")))
        with self.assertRaises(qa.Refused):
            peer.client.validate(revoke)

    def test_missing_and_unsigned_facts_fail_closed(self):
        peer = self.pair()
        peer.confirmed = False
        with self.assertRaises(qa.Refused):
            peer.visit()
        peer.confirmed = True
        peer.payload["documentation_final"]["final"] = False
        with self.assertRaises(qa.Refused):
            peer.visit()
        self.assertFalse(peer.practice.eligible(peer.condition))

    def test_committed_vectors(self):
        for path in ("final", "correction", "withdrawal"):
            bundle = json.loads((BASE / "examples" / (path + ".json")).read_text())
            self.check(bundle)

    def test_fail_closed(self):
        src = json.loads((BASE / "examples/correction.json").read_text())
        for target, name, value in [
            ("route", "state", "disabled"), ("route", "state", "paused"), ("route", "grant", "denied"),
            ("route", "grant", "historical"), ("event", "tenant_id", ident()), ("event", "link_id", ident()),
            ("event", "purpose", "intake"), ("event", "destination_id", ident()), ("event", "facts_pin", "0"*64),
            ("event", "source_id", ident()), ("event", "mapping_pin", "9"*64), ("event", "link_pin", "1"*64),
            ("receipt", "recipient_id", ident()), ("receipt", "delivery_id", ident()),
            ("receipt", "route_id", ident()), ("receipt", "action", "review_withdrawal"),
            ("receipt", "status", "reconcile"), ("receipt", "event_sha256", "0"*64),
        ]:
            with self.subTest(target=target, field=name):
                b = deepcopy(src)
                b[target][name] = value
                if target == "event":
                    b["receipt"]["event_sha256"] = digest(b["event"])
                self.assertNotEqual(inspect(b).returncode, 0)
        for key in ("previous", "targets"):
            b = deepcopy(src)
            b["event"]["change"][key][0]["ref"] = ident()
            b["receipt"]["event_sha256"] = digest(b["event"])
            self.assertEqual(inspect(b).stderr.strip(), "lineage_mismatch")

    def test_no_content_in_notice(self):
        b = json.loads((BASE / "examples/final.json").read_text())
        for where in (b["event"], b["event"]["change"], b["event"]["change"]["targets"][0]):
            where["clinical_note"] = "forbidden"
            self.assertFalse(SCHEMA["event"].is_valid(b["event"]))
            b["receipt"]["event_sha256"] = digest(b["event"])
            self.assertEqual(inspect(b).stderr.strip(), "invalid_shape")
            del where["clinical_note"]

    def test_historical_scope_and_unresolved_status(self):
        b = json.loads((BASE / "examples/withdrawal.json").read_text())
        b["route"]["grant"] = "historical"
        b["receipt"]["status"] = "reconcile"
        self.check(b)
        b["route"]["state"] = "paused"
        self.assertEqual(inspect(b).stderr.strip(), "route_denied")
        b = json.loads((BASE / "examples/correction.json").read_text())
        b["receipt"]["status"] = "retry"
        self.check(b)


if __name__ == "__main__":
    unittest.main(verbosity=2)
