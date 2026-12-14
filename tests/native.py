"""Disposable, pinned native connectors. Never copy clinical content to the outbox."""
from dataclasses import replace
from hashlib import sha256
import json
from threading import RLock
from uuid import UUID

import clinical_facts_qa as qa
from open_practice.ehr_wire import facts
from test_exchange import EVENT, RECEIPT, READ, FACTS, LINK, MAPPING, digest, request, uid

LOCK = "e53c186cb1f8990e02f30f73f8c9572ef849363ab08d3cf1ddfc8d9712d2a78d"


def check_pins(lock, mapping):
    if sha256(lock).hexdigest() != LOCK or sha256(mapping).hexdigest() != MAPPING:
        raise ValueError("pinned contracts required")
    pins = json.loads(mapping)
    if (pins["facts_pin"], pins["link_pin"], pins["version"]) != (FACTS, LINK, "2.0"):
        raise ValueError("native pin mismatch")


def configure(contracts):
    global LOCK_BYTES, MAPPING_BYTES, MAP
    LOCK_BYTES = (contracts/"upstreams.lock.json").read_bytes()
    MAPPING_BYTES = (contracts/"v1/openchart-mapping.json").read_bytes()
    check_pins(LOCK_BYTES, MAPPING_BYTES)
    MAP = json.loads(MAPPING_BYTES)


def independent(a, b):
    peers = (a.peer, b.peer)
    ledgers = [p for peer in peers for p in (peer.chart_db, peer.practice_db)]
    if (any(x.samefile(y) for i, x in enumerate(ledgers) for y in ledgers[:i])
            or a.peer.config["key"] == b.peer.config["key"]
            or a.peer.client.key == b.peer.client.key or a.peer.server.key == b.peer.server.key
            or a.peer.server.link == b.peer.server.link):
        raise ValueError("shared trust or ledger")


def require(condition):
    if not condition:
        raise qa.Refused("request_refused")


class Pair:
    """Separate publishers, practices, native signing domains and peer ledgers per pair."""
    def __enter__(self):
        check_pins(LOCK_BYTES, MAPPING_BYTES)
        self.peer = peer = qa.Interoperability("runTest")
        peer.setUp()
        try:
            for channel in (peer.server, peer.client):
                require(channel.pin == FACTS and channel.version == "2.0")
            peer.payload["conditions"] = peer.payload["conditions"][:1]
            peer.payload.pop("procedures", None)
            self.binding = dict(tenant_id=uid(), route_id=uid(), source_id=uid(), destination_id=uid(),
                                link_id=peer.server.link, purpose="billing", profile=MAP["profile"],
                                facts_pin=FACTS, link_pin=LINK, mapping_pin=MAPPING)
            self.items, self.packets, self.refs, self.acks = {}, {}, {}, {}
            self.current = peer.condition
            self.latest = self.pilot = self.pending = self.revision = None
            self.review_lock = RLock()
            self.reads = self.dispatches = 0
            return self
        except BaseException:
            peer.doCleanups()
            raise

    def __exit__(self, *_):
        self.peer.doCleanups()

    def pointer(self, p):
        key = (p["resource_type"], p["id"])
        return dict(kind=key[0], ref=self.refs.setdefault(key, uid()), version=p["version"])

    def project(self, packet, source, delivery):
        client = self.peer.client
        msg = client.unpack("notify", packet)
        client.validate(msg)
        kind = MAP["changes"][msg["message_type"]]["type"]
        native = msg["payload"]
        change = dict(type=kind, targets=[self.pointer(p) for p in native["resource_refs"]])
        if kind == "correction":
            change["previous"] = [self.pointer(p) for p in native["supersedes"]]
        if kind == "withdrawal":
            change["reason"] = ("entered_in_error" if native.get("retraction_reason") == "entered_in_error"
                                else "withdrawn")
        return dict(self.binding, source_event_id=source, delivery_id=delivery, message_id=msg["message_id"],
                    encounter_ref=self.pointer(self.peer.encounter)["ref"], change=change)

    def publish(self, kind):
        p = self.peer
        source, delivery = uid(), uid()
        if kind == "final":
            args = (qa.FINAL, [p.condition])
            options = dict(encounter=qa.ENC)
        elif kind == "correction":
            self.current = dict(p.condition, version=2)
            row = p.payload["conditions"][0]
            row.update(version=2, supersedes=p.condition)
            row["code"]["code"] = "Z23"
            args = (qa.CORRECT, [self.current])
            options = dict(encounter=qa.ENC, old=[p.condition])
        elif kind == "withdrawal":
            args = (qa.RETRACT, [self.current])
            options = dict(reason="withdrawn")
        else:
            raise ValueError("unexpected change")
        packet = p.chart.notify(*args, event=source, **options)
        require(packet == p.chart.notify(*args, event=source, **options))
        event = self.project(packet, source, delivery)
        self.packets[delivery] = packet
        self.items[delivery] = dict(sequence=len(self.items)+1, event=event)
        self.latest = delivery
        return event

    def verify(self, key):
        item = self.items[key]
        e = item["event"]
        require(self.project(self.packets[key], e["source_event_id"], key) == e)
        return item

    def dispatch(self, key):
        e = self.verify(key)["event"]
        self.dispatches += 1
        packet = self.packets[key]
        signed = self.peer.post(packet)
        require(self.peer.post(packet) == signed)
        native = self.peer.server.unpack("receipt/"+e["message_id"], signed)
        status = "retry" if native.get("retry") else "reconcile" if native.get("reconcile") else "accepted"
        result = dict(route_id=e["route_id"], delivery_id=key, recipient_id=e["destination_id"],
                      event_sha256=digest(e), action=native["action"], status=status)
        self.acks[key] = result
        return result

    def send(self, kind):
        with self.review_lock:
            event = self.publish(kind)
            key = event["delivery_id"]
            if self.pilot:
                for _ in range(2):
                    require(self.pilot.api("publisher", EVENT, event) == (202, {"delivery_id": key}))
                for _ in range(2):
                    require(self.pilot.api("recipient", RECEIPT, self.acks[key]) == (204, None))
            else:
                self.dispatch(key)
            return event

    def current_read(self, key):
        return (self.pending is not None and self.latest == key == self.pending[0]
                and self.revision == self.pending[1] and self.peer.access == "active"
                and self.items[key]["event"]["change"]["type"] != "withdrawal")

    def call(self, op, id, request_id=None):
        if op == "grant":
            return self.peer.access == "active"
        if op == "verify":
            return self.verify(id)
        if op == "dispatch":
            return self.dispatch(id)
        if op == "release":
            return self.current_read(id)
        require(op == "read" and self.current_read(id))
        _, _, nonce, packet = self.pending
        require(request_id == str(UUID(hex=nonce)))
        self.reads += 1
        reply = self.peer.read(packet)
        client = self.peer.client
        answer = client.unpack("response/"+nonce, reply)
        client.validate(answer)
        require(answer["message_type"] == "facts.result")
        points = facts(answer["payload"], qa.ENC)
        event = self.items[id]["event"]
        expected = [self.pointer(self.peer.encounter), *event["change"]["targets"]]
        require([self.pointer(p) for p in points] == expected and self.current_read(id))
        if event["change"]["type"] == "correction":
            prior = [self.pointer(row["supersedes"]) for row in answer["payload"]["conditions"]]
            require(prior == event["change"]["previous"])
        return dict(request_id=request_id, packet=reply.hex())

    def visit(self, event):
        if not self.pilot:
            return self.peer.visit()
        with self.review_lock:
            expected = self.revision
            key = event["delivery_id"]

            def authorize():
                return self.peer.access if self.revision == expected and self.latest == key else "denied"

            def exchange(packet):
                q = self.peer.server.unpack("read", packet)
                require(q["encounter"] == qa.ENC)
                nonce = q["nonce"]
                self.pending = (key, expected, nonce, packet)
                query = request(event, str(UUID(hex=nonce)))
                code, answer = self.pilot.api("recipient", READ, query)
                require(code == 200 and self.current_read(key) and answer["request_id"] == query["request_id"])
                return bytes.fromhex(answer["packet"])

            # Receiver.read checks permission again inside its native commit transaction.
            client = replace(self.peer.client, authorize=authorize)
            receiver = qa.Receiver(client, self.peer.practice_db)
            try:
                result = receiver.read(exchange, qa.ENC)
                require(result is not None)
                self.revision = result.revision
                return result
            finally:
                self.pending = None
