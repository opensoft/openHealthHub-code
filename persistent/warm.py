"""Repeated native transactions against one inertly prepared, isolated peer set."""
import json

from distribution import seal
from installed import run as sites
from persistent.exchange import ACCEPTED, Session, canonical, digest, now
from persistent.peer_case import Peers, verify_fence
from persistent.qualification import Load, require
from persistent.endurance import number


def rotate_after(index, size):
    require(size in (4, 96) and number(index) and index < 3*size)
    return (index+1) % 2 == 0


def reserve(count, started, stamp):
    require(all(number(n) for n in (count, started, stamp))
            and count+7 <= 64 and 0 <= stamp-started < 235000)
    return True


def effect(before, after):
    require(before.keys() == after.keys())
    for name in ("accepted", "receipts", "events", "deliveries"):
        require(number(after[name]) and after[name] == before[name]+1)
    for name in ("billing", "batches", "outbound"):
        require(number(after[name]) and after[name] == before[name])
    require(after["outbound"] == 0)


def histories(source, practice, prior, mid, reads):
    require(mid not in prior and practice.get(mid) and source["receipts"] == practice)
    require(practice == prior | {mid:practice[mid]})
    require(len(source["reads"]) == len(reads) and set(source["reads"]) == reads)


class NativeLoad(Load):
    def accepted(self, op):
        super().accepted(op, now())


class Warm(Peers):
    def __init__(self, group, bindings, stack, control):
        super().__init__(group, bindings, stack, "test_native_trial")
        self.control = control
        self.observation = control.cutoff
        self.tasks, self.history, self.reads = [], {}, set()
        self.generations = []
        self.total = 0
        self.opened_generation = self.running = False
        self.point = None

    def decision(self, data):
        cmd = data["command"]
        op = cmd["op"]
        require(data["generation"] == len(self.workers))
        if op == "start":
            require(self.plan["new"] and not self.opened_generation and self.current())
            require(self.fence_generation == len(self.workers) or not self.workers)
            require(cmd["worker"] not in self.workers and cmd["until"] == self.plan["until"])
            require(data["checkpoint"] == self.point and now() < cmd["until"])
            self.workers.append(cmd["worker"])
            self.opened_generation = True
            self.total = 0
            return True
        if op == "resume":
            return self.opened_generation and not self.running and self.current()
        if op == "check":
            return False
        require(self.running and self.job and self.total < 64 and self.current())
        if op == "admit":
            require(cmd["item"] == self.job)
            self.meter.admit(now())
            return True
        return op in ("lease", "vote", "settle", "read", "release") and self.permitted(cmd)

    def decide(self, payload):
        data = json.loads(payload)
        require(canonical(data).decode() == payload and data["challenge"] not in self.used
                and now() < data["expires"] and self.pending is None)
        self.used.add(data["challenge"])
        if not self.decision(data):
            return None
        self.pending = payload
        return self.signer.sign(Session.domain + payload.encode()).hex()

    def started(self, proof, until):
        raw, self.pending = self.pending, None
        require(raw and json.loads(raw)["command"]["op"] == "start")
        require(now() < until <= min(json.loads(raw)["expires"], self.plan["until"]))
        require(seal.authentic(self.attestor, bytes.fromhex(proof),
                               ACCEPTED+until.to_bytes(8, "big")+raw.encode()))
        self.meter = None
        return True

    def confirm_return(self, frame):
        require(self.opened_generation and not self.running and frame["command"] == {"op":"resume"})
        self.running, self.total = True, 1
        self.meter = NativeLoad()

    def step(self, index, checkpoint):
        require(index == len(self.tasks) and self.pending is None and not self.waiting)
        require(self.point is None or self.point == checkpoint)
        self.point = checkpoint
        self.plan = self.control.step(index, self, checkpoint)
        self.job = self.query = self.packet = self.voted = None
        self.finished = self.attempted = self.reviewed = False
        self.permit_until = self.release_until = 0
        require(self.plan["new"] == (not self.running))
        if self.running:
            self.meter = NativeLoad()
        return self.plan

    def notification(self):
        require(self.current() and self.running and self.job is None)
        event = self.bindings[0] | self.relay.handle(0, "sign", visit=len(self.tasks))
        row, = self.relay.call(self.sites[0], "sweep")
        self.job = dict(sequence=row["sequence"], event=self.bindings[0] | row["event"])
        require(self.job["event"] == event and self.job["sequence"] == 1)
        return self.job

    def finish(self):
        require(super().finish())
        self.meter.commit(now())
        return True

    def begin(self):
        require(self.finished and self.query is None and self.current())
        self.query = self.relay.handle(0, "begin_review", visit=len(self.tasks))
        require(self.query["encounter_ref"] == self.job["event"]["encounter_ref"]
                and self.query["request_id"] not in self.reads)
        return self.query

    def end(self, release):
        packet, self.packet = self.packet, None
        result = self.relay.handle(0, "end_review", packet=packet if release else None)
        return (release and result["diagnosis_count"] == 1
                and self.relay.handle(0, "status", visit=len(self.tasks),
                                      revision=result["revision"]) == "unchanged")

    def read_group(self, operation):
        # Independent peers can service read-only requests concurrently.
        # Drain every reply in wire order before the next operation.
        require(operation in ("ledger","observe") and len(self.sites) == len(set(self.sites)) == 6)
        targets = self.sites
        request = dict(action=operation)
        if operation == "observe":
            targets = targets[:2]
            request.update(tasks=self.tasks+[self.job],held=[])
        for target in targets:
            sites.launcher.send(target,request)
        return [sites.receive(target,20) for target in targets]

    def observe(self):
        source, practice = self.read_group("observe")
        histories(source, practice, self.history, self.job["event"]["message_id"], self.reads)
        return practice

    def committed(self):
        self.observe()
        event = self.job["event"]
        return dict(route_id=event["route_id"], recipient_id=event["destination_id"],
                    delivery_id=event["delivery_id"], event_sha256=digest(event),
                    action=self.action, status="accepted")

    def ledgers(self):
        results = self.read_group("ledger")
        return [results[i] | results[i+1] for i in (0,2,4)]

    def compare(self, nonce):
        require(self.reviewed and nonce == self.query["request_id"] and nonce not in self.reads)
        self.reads.add(nonce)
        self.history = self.observe()
        after = self.ledgers()
        require(after[1:] == self.before[1:])
        effect(self.before[0], after[0])
        self.direct = self.bindings[2] | self.relay.handle(2, "sign", visit=len(self.tasks))
        event = self.job["event"]
        require(self.direct["message_id"] != event["message_id"] and self.control.live())
        require(self.relay.handle(2, "start", mid=self.direct["message_id"]) is True)
        require(self.relay.handle(2, "deliver") is True)
        require(self.relay.handle(2, "confirm", event=self.direct) == "read_final_facts")
        require(self.relay.handle(2, "finish", accepted=True) == 1)
        final = self.ledgers()
        require(final[:2] == after[:2])
        effect(after[2], final[2])
        self.before = final
        self.identities = (event["source_event_id"], event["message_id"],
                           event["delivery_id"], nonce, self.direct["message_id"])
        self.tasks.append(self.job)
        self.total += self.meter.decisions
        return True

    def fenced(self, receipts, budget):
        require(self.running and self.plan["retire"] and self.reviewed)
        require(verify_fence(receipts, self))
        require(budget == dict(count=self.total, prior_counts=self.generations[:63]))
        self.generations.insert(0, self.total)
        self.running = self.opened_generation = False
        return True

    def done(self, state):
        n = len(self.tasks)
        require(self.reviewed and self.finished and self.meter.decisions == 6
                and self.meter.backlog == 0 and self.meter.service and self.pending is None)
        require(all(state[k] == n for k in ("jobs", "reads", "settled", "attempts")))
        require(state["count"] == self.total and state["generation"] == len(self.workers)
                and state["until"] == self.plan["until"] and state["fenced"] is not self.running
                and state["paused"] is not self.running and not state["retired"]
                and state["prior_counts"] == self.generations[:64])
        require(state["deadline"] == min(state["started"]+240000, state["until"]))
        self.point = state["checkpoint"]
        self.control.record(self, state)
        return True

    def handle(self, operation, **fields):
        if operation in ("binding", "public", "opened"):
            require(not self.tasks and not self.workers)
            return super().handle(operation, **fields)
        if operation == "length":
            require(not self.tasks and not self.workers and self.control.size in (6,12,24))
            return self.control.size
        if operation == "step":
            return self.step(**fields)
        if operation == "closed":
            require(not self.running and len(self.tasks) == self.control.size)
            self.control.finish()
            self.completed = self.test
            return True
        require(self.control.measuring is True and self.control.live())
        if operation in ("started", "compare", "done", "fenced"):
            return getattr(self, operation)(**fields)
        require(operation in ("notification", "prepare", "commit", "current", "read", "end",
                              "begin", "finish", "confirm", "committed", "final", "accepted", "decide"))
        return super().handle(operation, **fields)
