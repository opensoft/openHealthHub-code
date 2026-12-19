"""Disposable test relay. The native practice votes on its open transaction."""
import json
from installed import run as sites
from distribution import seal
from persistent.custody import DER, valid_key
from persistent.exchange import ACCEPTED, Session, canonical, digest, now
from persistent.synthetic import Signer
from persistent.endurance import number
from hashlib import sha256


def effect(before, after):
    sites.require(before.keys() == after.keys())
    for name in ("accepted", "receipts", "events", "deliveries"):
        sites.require(number(after[name]) and after[name] == before[name]+1)
    for name in ("billing", "batches", "outbound"):
        sites.require(number(after[name]) and after[name] == before[name])
    sites.require(after["outbound"] == 0)


def reviewed_effect(before, after):
    # The final encounter and its single condition each contribute one evidence row.
    effect(before, after)
    sites.require(number(after["encounters"]) and after["encounters"] == before["encounters"]+1)
    sites.require(number(after["evidence"]) and after["evidence"] == before["evidence"]+2)


def comparison_ids(event, nonce, direct):
    fields = ("source_event_id", "message_id", "delivery_id")
    values = tuple(event.get(k) for k in fields) + (nonce,) + tuple(direct.get(k) for k in fields)
    sites.require(all(type(v) is str and 0 < len(v) <= 128 for v in values) and len(set(values)) == 7)
    return values


def direct_effect(before, after):
    effect(before, after)
    sites.require(number(after["evidence"]) and after["evidence"] == before["evidence"])
    sites.require(number(after["encounters"]) and after["encounters"] == before["encounters"]+1)


def verify_fence(receipts, peer):
    """Both decisions must come from the current Rust process, in order."""
    sites.require(type(receipts) is list and len(receipts) == 2)
    used = set()
    for action, (payload, proof, until) in zip(("pause", "fence"), receipts):
        sites.require(type(until) is int and now() < until < 2**63)
        message = ACCEPTED + until.to_bytes(8, "big") + payload.encode()
        sites.require(seal.authentic(peer.attestor, bytes.fromhex(proof), message))
        body = json.loads(payload)
        sites.require(body["command"] == {"op": action} and until <= body["expires"])
        sites.require(type(body["generation"]) is int and body["generation"] == len(peer.workers)
                      and body["challenge"] not in used | peer.used)
        used.add(body["challenge"])
    peer.used.update(used)
    peer.fence_generation = len(peer.workers)
    return True


MEASURED = "test_native_measured_set"


class Peers:
    meter = None
    observation = None

    def cutoff(self, deadline):
        return min(deadline, self.observation()) if self.observation else deadline

    def __init__(self, processes, bindings, stack, test):
        self.test = test
        self.stack = stack
        self.release = None
        self.saved = self.failed_at = self.duration = None
        self.interrupted = self.retry_grant = None
        self.lookup = self.retrying = False
        self.retry_due = 0
        self.read_vote = self.lease_vote = self.pending = self.attestor = None
        self.attest = lambda _: False
        self.signer = Signer(stack)
        self.completed = self.voted = self.query = None
        self.attempted = self.finished = self.reviewed = False
        self.permit_until = self.release_until = 0
        self.used = set()
        self.workers = []
        self.fence_generation = None
        self.window_end = None
        self.sites = processes
        self.bindings = bindings
        self.relay = sites.Handoff(processes)
        self.waiting = False
        self.packet = None
        self.job = None
        self.before = [self.relay.handle(i, "ledger") for i in range(3)]

    def opened(self, key):
        attestor = DER + bytes.fromhex(key)
        sites.require(valid_key(attestor) and not self.waiting and self.packet is None)
        sites.require(self.attestor != attestor and (self.meter is None or self.attestor is None))
        sites.require(self.attest(key) is True)
        self.attestor = attestor
        self.read_vote = self.lease_vote = self.pending = None
        self.release_until = self.permit_until = 0
        return True

    def observed(self, until):
        # Verification can straddle a pulse. Require a live observation on this
        # same lease. Never extend the writer's original signed deadline.
        sites.require(now() < until)
        deadline = self.cutoff(until)
        if deadline <= now() < until and self.meter is not None:
            sites.require(self.meter.live())
            deadline = self.cutoff(until)
        sites.require(now() < deadline <= until)
        return deadline

    def accepted(self, proof, until):
        """Use one writer acknowledgement of this exact signed command."""
        payload, self.pending = self.pending, None
        sites.require(payload and type(until) is int and 0 < until < 2**63)
        message = ACCEPTED + until.to_bytes(8, "big") + payload.encode()
        sites.require(seal.authentic(self.attestor, bytes.fromhex(proof), message))
        frame = json.loads(payload)
        sites.require(until <= frame["expires"])
        cmd, deadline = frame["command"], self.observed(until)
        op = cmd["op"]
        if self.meter is not None:
            self.meter.accepted(op)
        if self.meter is not None and op in ("admit", "settle"):
            return True
        if op == "retry":
            self.retrying = True
            self.retry_due = now()+2000
        elif op == "lease":
            self.lease_vote = (cmd["delivery"], deadline)
        elif op == "read":
            self.read_vote = (cmd["delivery"], cmd["nonce"], deadline)
        elif op == "vote":
            self.voted = cmd["token"]
            self.permit_until = min(now()+1000, deadline)
        elif op == "resume":
            self.confirm_return(frame)
        elif op == "release":
            self.release_until = min(now()+1000, deadline)
        else:
            raise ValueError("unexpected proof")
        return True

    def confirm_return(self, frame):
        raise ValueError("return is unavailable")

    def consume_lease(self, event):
        lease, self.lease_vote = self.lease_vote, None
        sites.require(lease and lease[0] == event["delivery_id"] and now() < lease[1])
        return lease[1]

    def checkpoint(self, state, nonce):
        sites.require(self.test in ("test_native_failover", "test_native_cold_restore")
                      and self.reviewed and self.current())
        sites.require(state["paused"] and state["fenced"] and state["reads"] == 1)
        sites.require(state["jobs"] == state["settled"] == state["attempts"] == 1)
        sites.require(self.query["request_id"] == nonce and self.saved is None)
        sites.require(self.fence_generation == len(self.workers) == state["generation"] == 1)
        sites.require(self.attestor and self.attest(self.attestor[12:].hex())
                      and self.inspect_journal(state["checkpoint"]))
        self.original_attestor = self.attestor
        self.cold_request = None
        self.saved = state, self.histories()
        return True

    def histories(self):
        committed = self.committed()
        ledgers = [self.relay.handle(i, "ledger") for i in range(3)]
        sites.require(ledgers[1:] == self.before[1:])
        reviewed_effect(self.before[0], ledgers[0])
        source = self.relay.call(self.sites[0], "observe", tasks=[self.job], held=[])
        sites.require(source.get("reads") == [self.query["request_id"]])
        return digest([committed, ledgers, source])

    def loss(self):
        sites.require(self.saved is not None and self.failed_at is None)
        self.failed_at = now()
        return True

    def witness(self):
        sites.require(self.failed_at is not None and self.saved and self.current())
        return self.saved[0]["checkpoint"]

    def restored(self, state, status=None):
        sites.require(self.test in ("test_native_failover", "test_native_cold_restore")
                      and self.failed_at is not None and self.duration is None)
        sites.require(self.current() and self.saved == (state, self.histories()))
        reconciled = now()-self.failed_at
        if self.test == "test_native_cold_restore":
            from persistent.standby import verify_status
            sites.require(self.attestor != self.original_attestor and self.cold_request)
            request, prior, start, expires = self.cold_request
            self.cold_request = None
            verify_status(self.attestor, status, state["checkpoint"], request, start-10,
                          min(now(), expires-1))
            sites.require(status["generation"] == state["generation"] and
                          status["challenge"] != prior and now() < expires)
            # Distinct refusal sites keep bounded, message-free tracebacks useful.
            if not self.attest(self.attestor[12:].hex()):
                raise ValueError("cold recovery writer")
            if not self.inspect_journal(state["checkpoint"]):
                raise ValueError("cold recovery journal")
            if not self.current():
                raise ValueError("cold recovery authority")
            if now() >= expires:
                raise ValueError("cold recovery expiry")
        else:
            # Recheck the replacement's live lock, histories and journal after reconciliation.
            sites.require(self.verified())
        duration = now()-self.failed_at
        sites.require(0 < reconciled <= duration <= 3_600_000)
        self.reconciled_ms = reconciled
        self.duration = duration
        return True

    def recovered(self):
        sites.require(self.test == "test_native_recovered_reply")
        sites.require(self.lookup and self.finished and self.current())
        return True

    def interrupt(self, event, token):
        sites.require(self.test == "test_native_explicit_retry")
        sites.require(self.job["event"] == event and self.current() and not self.attempted)
        self.consume_lease(event)
        self.attempted = True
        sites.require(self.relay.handle(0, "start", mid=event["message_id"]) is True)
        reply = self.relay.call(self.sites[1], "crash_receive", frame=self.relay.frames[0],
                                event=event, boundary="before")
        sites.require(reply == "stopped" and self.absent())
        sites.require(self.relay.handle(0, "finish", accepted=False) == 0)
        self.interrupted = token
        return True

    def absent(self):
        return self.relay.call(self.sites[1], "absent", event=self.job["event"]) is True

    def authorize_retry(self, event, token):
        sites.require(self.test == "test_native_explicit_retry")
        sites.require(token and self.interrupted == token and self.job["event"] == event)
        sites.require(not self.retrying and self.current() and self.absent())
        # Wait for the chart's native retry deadline independently of the
        # writer lease and backoff. The fixture authorizes one attempt only.
        from runpy import run_path
        await_ready = run_path(str(sites.CODE / "recovery/schedule.py"))["await_ready"]
        mid = event["message_id"]
        await_ready(lambda _: self.relay.call(self.sites[0], "due", mid=mid, attempt=1))
        sites.require(self.current() and self.absent())
        self.retry_grant = token
        return True

    def retry_vote(self, cmd):
        if (self.test != "test_native_explicit_retry" or not self.retry_grant
                or self.retry_grant != cmd["token"] or not cmd["absent"]):
            return False
        self.retry_grant = None
        return self.current() and self.absent()

    def limit(self):
        return min(now()+28_800_000, self.window_end) if self.window_end else now()+28_800_000

    def decide(self, payload):
        """The observer holds a separate key. It can authorize only this drill."""
        self.pending = None
        data = json.loads(payload)
        sites.require(canonical(data).decode() == payload)
        sites.require(data["challenge"] not in self.used and now() < data["expires"])
        self.used.add(data["challenge"])
        cmd = data["command"]
        op = cmd["op"]
        if (self.test == "test_native_cold_restore" and self.failed_at is not None
                and op == "check"):
            sites.require(data["checkpoint"] == self.saved[0]["checkpoint"]
                          and data["generation"] == self.saved[0]["generation"])
            self.cold_request = sha256(payload.encode()).hexdigest(), data["challenge"], now(), data["expires"]
            return None
        if op == "start":
            sites.require(data["generation"] == len(self.workers) < 2)
            sites.require(cmd["worker"] not in self.workers and self.current())
            if self.workers:
                sites.require(self.job and cmd["until"] == self.window)
            else:
                sites.require(now() < cmd["until"] <= self.limit())
                self.window = cmd["until"]
            self.workers.append(cmd["worker"])
        elif not self.job or not self.workers or now() >= self.window:
            return None
        elif op == "admit":
            sites.require(cmd["item"] == self.job and self.current())
        elif not self.permitted(cmd):
            return None
        self.pending = payload
        return self.signer.sign(Session.domain + payload.encode()).hex()

    def permitted(self, cmd):
        op, event = cmd["op"], self.job["event"]
        match = cmd.get("delivery") == event["delivery_id"]
        if op == "lease":
            eligible = not self.attempted or (self.retrying and now() >= self.retry_due)
            return match and eligible and self.lease_vote is None and self.current()
        if op == "retry" and match:
            return self.retry_vote(cmd)
        if op == "vote" and self.waiting and match and self.current():
            return True
        if op == "settle":
            return (self.finished and self.voted == cmd["token"] and self.current()
                    and cmd["proof"] == self.committed())
        if op in ("read", "release") and self.query and self.current():
            return self.permit_review(cmd, event)
        # This observer has no authority for resume or history.
        return False

    def permit_review(self, cmd, event):
        op = cmd["op"]
        expected = {"op": op, "delivery": event["delivery_id"], "nonce": self.query["request_id"],
                    "consent": True, "finality": True, "revision": self.job["sequence"],
                    "source": event["source_id"], "link": event["link_id"], "lineage": digest(event),
                    "mapping": event["mapping_pin"], "facts": "2.0", "relationship": "1.0",
                    "purpose": event["purpose"]}
        if cmd != expected:
            return False
        if op == "read":
            return self.packet is None and self.read_vote is None
        return bool(self.packet and self.current_source())

    def begin(self):
        sites.require(self.finished and self.query is None and self.current())
        self.query = self.relay.handle(0, "begin_review", visit=0)
        sites.require(self.query["encounter_ref"] == self.job["event"]["encounter_ref"])
        return self.query

    def current_source(self):
        return self.relay.handle(0, "current", event=self.job["event"],
                                 request_id=self.query["request_id"]) is True

    def finish(self):
        sites.require(self.action == "read_final_facts" and self.current())
        self.finished = self.relay.handle(0, "finish", accepted=True) == 1
        return self.finished

    def current(self):
        if self.waiting:
            # Practice is inside receive and waiting for a single answer on
            # this same pipe. Its own authority was checked in that transaction.
            return self.relay.call(self.sites[0], "authority", binding=self.bindings[0])
        return sites.authority(self.sites, self.bindings, self.bindings[0])

    def notification(self):
        sites.require(self.current() and self.job is None)
        event = self.bindings[0] | self.relay.handle(0, "sign", visit=0)
        row, = self.relay.call(self.sites[0], "sweep")
        self.job = {"sequence": row["sequence"], "event": self.bindings[0] | row["event"]}
        sites.require(self.job["event"] == event)
        return self.job

    def prepare(self, event):
        sites.require(event == self.job["event"] and self.current())
        deadline = self.consume_lease(event)
        if self.retrying:
            sites.require(now() >= self.retry_due and self.absent() and now() < deadline)
            self.retrying = False
            self.relay.frames[0] = self.relay.call(self.sites[0], "retry",
                                                   mid=event["message_id"], attempt=1)
        else:
            sites.require(not self.attempted)
            sites.require(self.relay.handle(0, "start", mid=event["message_id"]) is True)
        boundary = "after" if self.test == "test_native_recovered_reply" else "ordinary"
        sites.launcher.send(self.sites[1], {"action": "crash_receive", "boundary": boundary,
                                           "frame": self.relay.frames[0], "event": event})
        sites.require(sites.receive(self.sites[1], 6) == {"vote": "effect"})
        self.waiting = self.attempted = True
        return True

    def commit(self, permit):
        sites.require(self.waiting)
        if permit:
            sites.require(type(permit) is int and self.voted and self.current())
            permit = self.cutoff(min(permit, self.permit_until))
            sites.require(now() < permit)
        self.waiting = False
        sites.launcher.send(self.sites[1], permit)
        reply = sites.receive(self.sites[1], 6)
        if self.test == "test_native_recovered_reply":
            self.lookup = reply == "recovered"
            return self.lookup
        return reply == "committed"

    def read(self, event, nonce):
        sites.require(self.query["request_id"] == nonce and event == self.job["event"])
        vote, self.read_vote = getattr(self, "read_vote", None), None
        sites.require(vote and vote[:2] == (event["delivery_id"], nonce))
        sites.require(self.packet is None and self.current() and now() < self.cutoff(vote[2]))
        result = self.relay.handle(0, "read", event=event, request_id=nonce)
        sites.require(result["request_id"] == nonce)
        self.packet = result["packet"]
        return True

    def authorize_end(self, release):
        permitted = (type(release) is int and self.current() and self.current_source()
                     and now() < self.cutoff(min(release, self.release_until)))
        result = self.end(permitted)
        self.reviewed = permitted and result
        return self.reviewed

    def end(self, release):
        packet, self.packet = self.packet, None
        result = self.relay.handle(0, "end_review", packet=packet if release else None)
        return (release and result["diagnosis_count"] == 1
                and self.relay.handle(0, "status", visit=0,
                                      revision=result["revision"]) == "unchanged")

    def confirm(self, event):
        sites.require(event == self.job["event"])
        self.action = self.relay.handle(0, "confirm", event=event)
        return self.action

    def committed(self):
        from hashlib import sha256
        import json
        from installed.inputs import require
        source, practice = (self.relay.call(p, "observe", tasks=[self.job], held=[])
                            for p in self.sites[:2])
        event = self.job["event"]
        require(source["receipts"] == practice and list(practice) == [event["message_id"]])
        require(practice[event["message_id"]])
        # Only project fields already checked by both native applications.
        encoded = json.dumps(event, sort_keys=True, separators=(",", ":")).encode()
        return {"route_id": event["route_id"], "recipient_id": event["destination_id"],
                    "delivery_id": event["delivery_id"], "event_sha256": sha256(encoded).hexdigest(),
                    "action": self.action, "status": "accepted"}

    def compare(self, nonce):
        sites.require(self.reviewed and nonce == self.query["request_id"])
        source, practice = (self.relay.call(p, "observe", tasks=[self.job], held=[])
                            for p in self.sites[:2])
        sites.require(source["receipts"] == practice and len(practice) == 1)
        sites.require(source["reads"] == [nonce])
        after = [self.relay.handle(i, "ledger") for i in range(3)]
        sites.require(after[1:] == self.before[1:])
        reviewed_effect(self.before[0], after[0])
        # Independently commit a different notification on the direct pair.
        control = self.bindings[2] | self.relay.handle(2, "sign", visit=0)
        comparison_ids(self.job["event"], nonce, control)
        sites.require(self.relay.handle(2, "start", mid=control["message_id"]) is True)
        sites.require(self.relay.handle(2, "deliver") is True)
        sites.require(self.relay.handle(2, "confirm", event=control) == "read_final_facts")
        sites.require(self.relay.handle(2, "finish", accepted=True) == 1)
        final = [self.relay.handle(i, "ledger") for i in (0, 1, 2)]
        sites.require(final[:2] == after[:2])
        direct_effect(after[2], final[2])
        self.counts = {"commits": final[0]["accepted"]-self.before[0]["accepted"],
                           "receipts": len(practice), "reads": len(source["reads"]),
                           "direct": final[2]["accepted"]-self.before[2]["accepted"],
                           "backlog": final[0]["outbound"]}
        if self.test in ("test_native_failover", "test_native_cold_restore"):
            sites.require(self.duration is not None)
        if self.test in ("test_native_failover", "test_native_commit_and_fresh_review"):
            sites.require(self.fence_generation == len(self.workers) == 2)
        if self.test == MEASURED:
            sites.require(self.meter is not None and self.fence_generation == len(self.workers) == 1)
        sites.require(self.test in (MEASURED, "test_native_commit_and_fresh_review", "test_native_cold_restore",
                                    "test_native_failover",
                                    "test_native_recovered_reply", "test_native_explicit_retry"))
        sites.require((self.test == "test_native_recovered_reply") == self.lookup)
        sites.require((self.test == "test_native_explicit_retry") == bool(self.interrupted))
        self.completed = self.test
        return True

    def held(self, lost):
        sites.require(type(lost) is bool and self.attempted and not self.finished)
        # The chart receives no receipt. Discard the transient response
        # and inspect counts only. No historic lookup or second dispatch.
        sites.require(self.relay.handle(0, "finish", accepted=False) == 0)
        after = [self.relay.handle(i, "ledger") for i in range(3)]
        sites.require(after[1:] == self.before[1:])
        for key in ("accepted", "billing", "batches"):
            sites.require(after[0][key] == self.before[0][key])
        sites.require(after[0]["receipts"] == self.before[0]["receipts"] + int(lost))
        sites.require(after[0]["outbound"] == 1)
        self.completed = "test_native_lost_reply" if lost else "test_native_revoke_during_prepare"
        return True

    def handle(self, operation, **fields):
        actions = {"loss": self.loss, "checkpoint": self.checkpoint,
                   "fenced": lambda receipts, budget: verify_fence(receipts, self),
                   "limit": self.limit,
                   "restored": self.restored, "witness": self.witness,
                   "opened": self.opened, "accepted": self.accepted,
                   "interrupt": self.interrupt, "authorize_retry": self.authorize_retry,
                   "recovered": self.recovered, "current": self.current, "notification": self.notification,
                   "binding": lambda: self.bindings[0], "prepare": self.prepare,
                   "commit": self.commit, "read": self.read, "end": self.authorize_end,
                   "compare": self.compare, "held": self.held,
                   "begin": self.begin, "finish": self.finish,
                   "public": lambda: self.signer.public.hex(), "decide": self.decide,
                   "confirm": self.confirm, "committed": self.committed,
                   "final": lambda event, nonce: self.relay.handle(0, "current", event=event,
                                                                  request_id=nonce)}
        sites.require(type(operation) is str and operation in actions and self.completed is None)
        if operation in ("interrupt", "authorize_retry"):
            sites.require(self.test == "test_native_explicit_retry")
        return actions[operation](**fields)
