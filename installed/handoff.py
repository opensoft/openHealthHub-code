"""Only verified opaque items cross the Rust adapter pipe."""
from test_exchange import EVENT, RECEIPT, STATUS, digest


class DeliveryAdapter:
    def __init__(self, binding):
        self.binding = binding
        self.pending = None
        self.sends = self.lookups = 0
        self.fault = None
        self.accepted = set()

    def call(self, op, id, request_id=None):
        item = self.pending
        current = item is not None and item["event"]["delivery_id"] == id
        if op == "grant":
            if not (id == self.binding["route_id"] or current or id in self.accepted):
                return False
            return self.rpc(authority=self.binding) is True
        if not current:
            return None
        event = item["event"]
        if op == "verify":
            projection = self.peer("source", mid=event["message_id"])
            return item if self.binding | projection == event else None
        if op == "dispatch":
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

    def peer(self, operation, **fields):
        return self.rpc(index=0, operation=operation, **fields)

    def proof(self, event):
        if self.fault == "unproven":
            return None
        action = self.peer("confirm", event=event)
        if not action:
            return None
        return dict(route_id=event["route_id"], delivery_id=event["delivery_id"],
                    recipient_id=event["destination_id"], event_sha256=digest(event),
                    action=action, status="accepted")


class Exchange:
    def ledger(self, index):
        return self.b.rpc(index=index, operation="ledger")

    def rollback(self, index, visit):
        return self.b.rpc(index=index, operation="sign", rollback=True, visit=visit)

    def final(self, index, visit):
        return self.bindings[index] | self.b.rpc(index=index, operation="sign", visit=visit)

    def attempt(self, event, fault=None):
        baseline = self.ledger(0)
        current = self.journal()
        b = self.b
        b.fault = fault
        b.sends = b.lookups = 0
        b.pending = dict(event=event, sequence=1)
        b.fenced = lambda: (self.journal() == (current[0]+1, current[1]) and
                            self.ledger(0) == baseline)
        self.assertIs(b.peer("start"), True)
        accepted = False
        try:
            key = event["delivery_id"]
            try:
                status, value = self.p.api("publisher", EVENT, event)
            except ConnectionRefusedError:
                self.assertIsNotNone(self.p.proc.poll())
                return False
            if fault in ("lost", "unproven"):
                self.assertEqual(status, 503)
                self.assertEqual(self.journal(), (current[0]+1, current[1]))
                self.assertEqual(self.ledger(0)["accepted"], baseline["accepted"])
            else:
                self.assertEqual((status, value), (202, {"delivery_id": key}))
            proof = b.proof(event)
            if proof is None:
                return False
            self.assertEqual(self.p.api("recipient", RECEIPT, proof), (204, None))
            self.assertEqual(self.p.api("publisher", STATUS+key)[1]["state"], "acknowledged")
            self.assertEqual(self.journal(), (current[0]+1, current[1]+1))
            b.accepted.add(key)
            accepted = True
            return True
        finally:
            b.pending = None
            self.assertEqual(b.peer("finish", accepted=accepted), int(accepted))

    def deliver(self, event, fault=None):
        self.assertIs(self.attempt(event, fault), True)

    def direct(self, visit):
        event = self.final(2, visit)
        peer = self.b.rpc
        self.assertIs(peer(index=2, operation="start"), True)
        self.assertIs(peer(index=2, operation="deliver"), True)
        self.assertEqual(peer(index=2, operation="confirm", event=event), "read_final_facts")
        self.assertEqual(peer(index=2, operation="finish", accepted=True), 1)
