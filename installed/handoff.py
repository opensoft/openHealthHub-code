"""Only verified opaque items cross the Rust adapter pipe."""
from test_exchange import EVENT, RECEIPT, STATUS, READ, digest, request
from test_administration import command
from observer import effects, read_only


class DeliveryAdapter:
    def __init__(self, binding):
        self.binding = binding
        self.pending = None
        self.sends = self.lookups = 0
        self.fault = None
        self.accepted = set()
        self.history = None
        self.query = None
        self.observed = False

    def call(self, op, id, request_id=None):
        item = self.pending
        current = item is not None and item["event"]["delivery_id"] == id
        if op in ("read", "release"):
            return self.read_authority(op, id, request_id)
        if op == "grant":
            return self.grant(id, current)
        if not current:
            return None
        event = item["event"]
        if op == "verify":
            projection = self.peer("source", mid=event["message_id"])
            return item if self.binding | projection == event else None
        return self.confirm(op, event)

    def grant(self, id, current):
        if self.history:
            withdrawal, published = self.history
            if not self.peer("prior", event=withdrawal):
                return False
            if id == self.binding["route_id"]:
                return {"original": published["delivery_id"], "withdrawal": withdrawal["delivery_id"],
                            "source_event": withdrawal["source_event_id"], "message": withdrawal["message_id"]}
            return id == withdrawal["delivery_id"]
        if not (id == self.binding["route_id"] or current or id in self.accepted):
            return False
        return self.rpc(authority=self.binding) is True

    def confirm(self, op, event):
        if op == "dispatch":
            if self.fault in ("source", "destination"):
                self.revoke(self.fault)
            if self.sends or not self.fenced():
                return None
            self.sends += 1
            if self.peer("deliver") is not True or self.fault in ("lost", "unproven"):
                return None
        elif op == "lookup":
            self.lookups += 1
        else:
            return None
        return self.proof(event)

    def read_authority(self, op, key, request_id):
        if not self.query or key not in self.accepted or self.query["event"]["delivery_id"] != key:
            return False if op == "release" else None
        if op == "release":
            return (self.observed and self.peer("current", **self.query) is True
                    and self.rpc(authority=self.binding) is True)
        if request_id != self.query["request_id"] or self.observed:
            return None
        result = self.peer("read", **self.query)
        self.before_release()
        self.observed = True
        return result

    def peer(self, operation, **fields):
        return self.rpc(index=0, operation=operation, **fields)

    def proof(self, event):
        if self.fault == "unproven":
            return None
        action = self.peer("confirm", event=event)
        if not action:
            return None
        return {"route_id": event["route_id"], "delivery_id": event["delivery_id"],
                    "recipient_id": event["destination_id"], "event_sha256": digest(event),
                    "action": action, "status": "accepted"}


class Exchange:
    def ledger(self, index):
        return self.b.rpc(index=index, operation="ledger")

    def rollback(self, index, visit):
        return self.b.rpc(index=index, operation="sign", rollback=True, visit=visit)

    def final(self, index, visit):
        return self.bindings[index] | self.b.rpc(index=index, operation="sign", visit=visit)

    def ready_for_delivery(self, event, current, baseline, revision, fault):
        if self.journal() != (current[0]+1, current[1]) or self.ledger(0) != baseline:
            return False
        if fault == "late_revoke":
            self.b.revoke("source")
        return (self.b.grant(event["delivery_id"], True) is True and
                revision["state"] == "active" and self.observe() == revision)

    def attempt(self, event, fault=None):
        baseline = self.ledger(0)
        current = self.journal()
        b = self.b
        b.fault = fault
        b.sends = b.lookups = 0
        b.pending = {"event": event, "sequence": 1 if event["change"]["type"] == "final" else 2}
        revision = self.observe() if self.p.proc.poll() is None else None
        b.revoke = lambda side: self.decide(side, "revoke")
        b.fenced = lambda: self.ready_for_delivery(event, current, baseline, revision, fault)
        self.assertIs(b.peer("start", mid=event["message_id"]), True)
        accepted = False
        try:
            key = event["delivery_id"]
            try:
                status, value = self.p.api("publisher", EVENT, event)
            except ConnectionRefusedError:
                self.assertIsNotNone(self.p.proc.poll())
                return False
            if fault in ("source", "destination", "late_revoke"):
                self.assertEqual((status, value), (404, None))
                self.assertEqual(self.journal(), (current[0]+1, current[1]))
                return False
            if fault in ("lost", "unproven"):
                self.assertEqual(status, 503)
                self.assertEqual(self.journal(), (current[0]+1, current[1]))
                self.assertEqual(self.ledger(0)["accepted"], baseline["accepted"])
            else:
                self.assertEqual((status, value), (202, {"delivery_id": key}))
            if fault == "gap":
                self.assertEqual(b.sends, 0)
                self.assertEqual(self.journal(), (current[0]+1, current[1]))
                return False
            proof = b.proof(event)
            if proof is None:
                return False
            self.assertEqual(self.p.api("recipient", RECEIPT, proof), (204, None))
            if fault == "history":
                self.assertEqual(self.p.api("publisher", STATUS+key), (404, None))
            else:
                self.assertEqual(self.p.api("publisher", STATUS+key)[1]["state"], "acknowledged")
            self.assertEqual(self.journal(), (current[0]+1, current[1]+1))
            b.accepted.add(key)
            accepted = True
            return True
        finally:
            b.pending = None
            self.assertEqual(b.peer("finish", accepted=accepted), int(accepted))
            if accepted:
                self.assertTrue(effects(baseline, self.ledger(0)))

    def end_link(self):
        self.assertIs(self.b.peer("end_link"), True)

    def withdraw(self, visit, **args):
        result = self.b.peer("withdraw", visit=visit, **args)
        return self.b.binding | result if result else None

    def allow_history(self, event, published):
        self.assertIn(published["delivery_id"], self.b.accepted)
        self.assertIs(self.b.peer("authorize_history", event=event, published=published), True)
        self.b.history = (event, published)

    def history_proof(self):
        result = self.b.call("grant", self.b.binding["route_id"])
        return result if type(result) is dict else None

    def submitted_advice(self, prior):
        return self.b.peer("submitted", revision=prior["revision"])

    def deliver(self, event, fault=None):
        self.assertIs(self.attempt(event, fault), True)

    def direct(self, visit):
        self.apply(2, self.final(2, visit))

    def apply(self, index, event):
        if index == 0:
            return self.deliver(event)
        self.assertEqual(index, 2)
        peer = self.b.rpc
        self.assertIs(peer(index=2, operation="start", mid=event["message_id"]), True)
        self.assertIs(peer(index=2, operation="deliver"), True)
        action = {"final": "read_final_facts", "correction": "read_corrected_facts"}
        self.assertEqual(peer(index=2, operation="confirm", event=event), action[event["change"]["type"]])
        self.assertEqual(peer(index=2, operation="finish", accepted=True), 1)

    def interrupt(self, event):
        self.assertIs(self.b.peer("start", mid=event["message_id"]), True)
        item = self.b.peer("source", mid=event["message_id"])
        self.assertEqual(self.b.binding | item, event)
        self.assertEqual(self.b.peer("finish", accepted=False), 0)

    def correct(self, index, visit):
        item = self.b.rpc(index=index, operation="sign", visit=visit, correction=True)
        return self.bindings[index] | item

    def status(self, index, visit, result):
        return self.b.rpc(index=index, operation="status", visit=visit, revision=result["revision"])

    def versions(self, index, visit):
        return self.b.rpc(index=index, operation="history", visit=visit)

    def race(self, fault):
        if fault == "grant":
            self.decide("destination", "revoke")
        elif fault == "pause":
            self.assertEqual(command(self.p, "operator", "pause")[0], 200)
        elif fault:
            self.assertIs(self.b.peer("disturb", fault=fault), True)

    def release_allowed(self, event, active, late_fault):
        if late_fault:
            self.race(late_fault[5:])
        eligible = (self.b.read_authority("release", event["delivery_id"], None)
                    and self.observe() == active and active["state"] == "active")
        self.assertEqual(eligible, late_fault is None)
        return eligible

    def review(self, index, visit, event, fault=None):
        b = self.b
        frame = b.rpc(index=index, operation="begin_review", visit=visit)
        self.assertEqual(frame["encounter_ref"], event["encounter_ref"])
        nonce = frame["request_id"]
        if index == 2:
            return b.rpc(index=2, operation="direct_read", event=event, request_id=nonce)
        self.assertEqual(index, 0)
        self.last_request = request(event, nonce)
        b.query = {"event": event, "request_id": nonce}
        packet = None
        try:
            packet = self.read_packet(event, nonce, fault)
        finally:
            b.query = None
            try:
                if packet is None and fault in ("key", "link", "verification", "late_link"):
                    self.assertIs(b.peer("disturb", fault="restore"), True)
            finally:
                result = b.peer("end_review", packet=packet)
        if packet is None:
            self.assertIsNone(result)
        return result

    def read_packet(self, event, nonce, fault):
        if fault == "offline":
            with self.assertRaises(ConnectionRefusedError):
                self.p.api("recipient", READ, self.last_request)
            self.assertIsNotNone(self.p.proc.poll())
            return None
        late = fault in ("late_link", "late_pause")
        before = self.rows()
        active = self.observe()
        self.b.before_release = lambda: self.race(None if late else fault)
        self.b.observed = False
        code, answer = self.p.api("recipient", READ, self.last_request)
        self.assertTrue(self.b.observed)
        self.assertTrue(read_only(before, self.rows()))
        if fault and not late:
            self.assertEqual((code, answer), (404, None))
            if fault == "pause":
                self.assertEqual(self.observe()["state"], "paused")
            return None
        self.assertEqual(code, 200)
        self.assertEqual(answer["request_id"], nonce)
        if self.release_allowed(event, active, fault if late else None):
            return answer["packet"]
        return None
