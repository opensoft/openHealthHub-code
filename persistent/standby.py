"""Outside the disposable writer. Keep witnesses, duties and restore material separate."""
from base64 import b64decode, b64encode
from hashlib import sha256
import json
import secrets
import time

from installed import run as sites
from persistent import recovery
from persistent.custody import PROFILE, REQUEST, signed, token
from persistent.exchange import RECOVERY, Session, canonical, now
from persistent.peer_case import Peers
from persistent.synthetic import Signer


def verify_status(key, row, expected, request_hash, start, end):
    """Verify the pinned process just read this paused journal for this exact frame."""
    keys = {"checkpoint", "generation", "paused", "fenced", "challenge", "observed_at",
            "request_hash", "observation"}
    sites.require(type(row) is dict and row.keys() == keys)
    sites.require(type(row["observed_at"]) is int and start <= row["observed_at"] <= end)
    sites.require(row["checkpoint"] == expected and row["request_hash"] == request_hash
                  and row["paused"] is row["fenced"] is True)
    raw = canonical({k: row[k] for k in keys - {"observation"}})
    signed(key, bytes.fromhex(row["observation"]), b"openHealthHub/persistent/status/v1\0"+raw)


STOP = b"openHealthHub/persistent/stop/v1\0"


class Outage:
    """The receiver observes a real gap over its own five-second clock."""
    def __init__(self, stack):
        self.key = secrets.token_bytes(32)
        self.alerts = []
        self.primary, self.backup = Signer(stack), Signer(stack)
        self.receiver = None

    def begin(self):
        self.receiver = recovery.Monitor(self.key, self.alerts.append,
                                         self.primary.public, self.backup.public)
        self.sample(0, True)

    def sample(self, slot, present):
        due = self.receiver.start + 5000*slot
        time.sleep(max(0, (due-now())/1000))
        sites.require(due <= now() < due+5000)
        packet = None
        if present:
            row = {"alive": True, "authority": True, "storage": True, "route": "paused", "authorized": 1,
                       "queued": 0, "held": 0, "uncertain": 0, "rejected": 0, "expired": 0,
                       "disposal": "pending", "progress": 1}
            packet = recovery.telemetry.sign(self.key, slot, row)
        return self.receiver.sample(packet)

    def lost(self):
        self.sample(1, False)
        view = self.sample(2, False)
        sites.require("observation" in view["opened"] and view["queued"] is None)
        self.sample(3, False)
        sites.require([n["to"] for n in self.alerts] == ["primary", "backup"])
        primary, backup = self.alerts
        sites.require(not self.receiver.acknowledge(
            primary, self.primary.sign(self.receiver.receipt(primary))))
        sites.require(self.receiver.acknowledge(
            backup, self.backup.sign(self.receiver.receipt(backup))))

    def await_tick(self, first):
        slot = (now()-self.receiver.start)//5000 + 1 if first else self.receiver.last + 1
        time.sleep(max(0, (self.receiver.start+5000*slot-now())/1000))
        return slot


class Failover(Peers):
    def __init__(self, processes, bindings, stack, test, scope):
        super().__init__(processes, bindings, stack, test)
        sites.require(test == "test_native_failover")
        from persistent.custodians import Custodian
        self.roles = {role: Custodian(stack, role, external=True) for role in (*Session.votes, "fence")}
        self.image = recovery.Transfer()
        self.outage = Outage(stack)
        self.removed = self.approved = self.returned = False
        sites.require(token(scope))
        self.scope = scope
        self.point = self.grant = self.next_slot = self.last_challenge = None
        self.check_hash = None
        self.rounds = 0
        self.inspect_journal = lambda _: False
        self.successor = None
        stack.callback(self.discard)

    def discard(self):
        self.point = None
        self.image.discard()

    def role_key(self, role):
        sites.require(role in self.roles)
        return self.roles[role].public.hex()

    def sign_role(self, role, payload):
        sites.require(role in self.roles)
        message = bytes.fromhex(payload)
        if message.startswith(STOP):
            command = json.loads(message[len(STOP):])
            sites.require(role == "fence" and token(self.scope) and token(command.get("nonce"))
                          and command == {"action": "fence", "scope": self.scope, "audience": PROFILE,
                                              "nonce": command["nonce"]})
        elif message.startswith(REQUEST):
            sites.require(json.loads(message[len(REQUEST):])["role"] == role)
        elif message.startswith(RECOVERY):
            sites.require(role == "observer" and not self.removed and self.saved)
            sites.require(message.startswith(RECOVERY + self.saved[0]["checkpoint"].encode()))
        elif not self.permit_session(role, message):
            return None
        return self.roles[role].sign(message).hex()

    def permit_session(self, role, message):
        sites.require(message.startswith(Session.domain))
        data = json.loads(message[len(Session.domain):])
        sites.require(now() < data["expires"])
        op = data["command"]["op"]
        if self.point is not None:
            # Once sealed any new decision invalidates this backup, even
            # if a writer reply is subsequently lost.
            self.discard()
        if op in ("pause", "fence"):
            sites.require(role == ("operator" if op == "pause" else "fence"))
        else:
            sites.require(self.current())
        if op == "resume" and role == "approver":
            if not self.approved or self.returned:
                return False
            sites.require(self.ready() and data["generation"] == 2
                          and data["checkpoint"] == self.successor
                          and now() < data["expires"] <= self.grant.expires)
        return True

    def store(self, index, chunk):
        sites.require(self.saved and not self.removed)
        self.image.put(index, b64decode(chunk, validate=True))
        return True

    def seal(self, point, digest):
        sites.require(self.saved and not self.point and not self.removed)
        checkpoint, boot, signature = point
        sites.require(checkpoint == self.saved[0]["checkpoint"])
        signed(self.roles["observer"].public, bytes.fromhex(signature),
               RECOVERY + checkpoint.encode() + bytes.fromhex(boot))
        sites.require(self.scope == json.loads(bytes.fromhex(boot))["scope"])
        self.image.seal(digest)
        recovery.check_backup(b"".join(self.image.parts))
        self.point = point
        return True

    def recover(self):
        sites.require(self.removed and self.point and self.current())
        point, self.point = self.point, None
        return [point, self.image.digest, len(self.image.parts),
                self.query["request_id"], self.job["event"]["delivery_id"]]

    def fetch(self, index):
        sites.require(self.removed and self.point is None)
        return b64encode(self.image.take(index)).decode()

    def live(self):
        return (self.removed and self.attestor != self.former
                and self.attest(self.attestor[12:].hex()) and self.current()
                and self.saved[1] == self.histories())

    def verified(self):
        return self.live() and self.inspect_journal(self.saved[0]["checkpoint"])

    def await_sample(self):
        sites.require(self.removed and self.rounds < 2 and self.next_slot is None)
        self.next_slot = self.outage.await_tick(self.rounds == 0)
        return True

    def decide(self, payload):
        data = json.loads(payload)
        if data["command"]["op"] == "check" and self.next_slot:
            self.check_hash = sha256(payload.encode()).hexdigest()
        if data["command"]["op"] == "resume":
            sites.require(self.grant and data["expires"] <= self.grant.expires)
        return super().decide(payload)

    def observe(self, state, prior, challenge, status):
        sites.require(self.check_hash and self.next_slot)
        start = self.outage.receiver.start + 5000*self.next_slot
        verify_status(self.attestor, status, self.saved[0]["checkpoint"], self.check_hash,
                      start-10, min(now(), start+4999))
        sites.require(status["challenge"] == challenge and status["generation"] == state["generation"])
        self.check_hash = None
        sites.require(self.next_slot and (not self.rounds or self.last_challenge == prior))
        recovery.observe_round(self.saved[0], state, prior, challenge)
        sites.require(self.verified())
        view = self.outage.sample(self.next_slot, True)
        sites.require(("observation" in view["cleared"]) == (self.rounds == 1))
        self.last_challenge, self.next_slot = challenge, None
        self.rounds += 1
        return True

    def restored(self, state):
        sites.require(self.duration is None and self.failed_at and self.removed and self.rounds == 2)
        sites.require(self.image.cursor == len(self.image.parts) and self.image.cursor > 0)
        sites.require(canonical(state) == canonical(self.saved[0]) and self.verified())
        self.discard()
        return super().restored(state)

    def ready(self):
        return (self.duration is not None and self.live() and len(self.workers) == 2
                and now() < self.window and self.inspect_journal(self.successor))

    def decision(self):
        return {"scope": self.scope, "origin": self.saved[0]["checkpoint"], "worker": self.workers[1],
                    "generation": 2, "path": "persistent", "checkpoint": self.successor}

    def handback(self):
        sites.require(self.duration is not None and not self.approved and self.grant is not None)
        sites.require(self.ready())
        self.approved = self.grant.consume(self.decision(), self.proof)
        return self.approved

    def permitted(self, cmd):
        if cmd == {"op": "resume"}:
            if self.approved and not self.returned and self.ready() and now() < self.grant.expires:
                return True
            return False
        return super().permitted(cmd)

    def confirm_return(self, frame):
        sites.require(self.approved and not self.returned and now() < frame["expires"] <= self.grant.expires)
        sites.require(frame["generation"] == 2 and frame["checkpoint"] == self.successor
                      and frame["command"] == {"op": "resume"})
        self.returned = True

    def handle(self, operation, **fields):
        sites.require(operation != "loss" and self.completed is None)
        if operation == "compare":
            sites.require(self.returned and self.current() and self.saved[1] == self.histories())
        actions = {"role_key": self.role_key, "sign_role": self.sign_role, "store": self.store,
                       "seal": self.seal, "recover": self.recover, "fetch": self.fetch,
                       "await_sample": self.await_sample, "observe": self.observe,
                       "handback": self.handback, "phase": lambda: "return" if self.removed else "source"}
        if operation in actions:
            return actions[operation](**fields)
        return super().handle(operation, **fields)
