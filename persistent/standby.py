"""Outside the disposable writer. Keep witnesses, duties and restore material separate."""
from base64 import b64decode, b64encode
import json
import secrets
import time

from installed import run as sites
from persistent import recovery
from persistent.custody import REQUEST, signed
from persistent.exchange import RECOVERY, Session, canonical, now
from persistent.peer_case import Peers
from persistent.synthetic import Signer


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
            row = dict(alive=True, authority=True, storage=True, route="paused", authorized=1,
                       queued=0, held=0, uncertain=0, rejected=0, expired=0,
                       disposal="pending", progress=1)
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

    def clear(self, verify):
        # Do not fabricate healthy samples for time spent restoring.
        slot = (now()-self.receiver.start)//5000 + 1
        for n in (slot, slot+1):
            time.sleep(max(0, (self.receiver.start+5000*n-now())/1000))
            sites.require(verify())
            view = self.sample(n, True)
            sites.require(("observation" in view["cleared"]) == (n == slot+1))


class Failover(Peers):
    def __init__(self, processes, bindings, stack, test):
        super().__init__(processes, bindings, stack, test)
        sites.require(test == "test_native_failover")
        self.roles = {role: Signer(stack) for role in (*Session.votes, "fence")}
        self.image = recovery.Transfer()
        self.outage = Outage(stack)
        self.removed = self.approved = self.returned = False
        self.point = None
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
        if message.startswith(REQUEST):
            sites.require(json.loads(message[len(REQUEST):])["role"] == role)
        elif message.startswith(RECOVERY):
            sites.require(role == "observer" and not self.removed and self.saved)
            sites.require(message.startswith(RECOVERY + self.saved[0]["checkpoint"].encode()))
        else:
            sites.require(message.startswith(Session.domain))
            data = json.loads(message[len(Session.domain):])
            sites.require(now() < data["expires"] and self.current())
            if data["command"]["op"] == "resume" and role == "approver":
                if not self.approved or self.returned:
                    return None
                sites.require(self.ready() and data["generation"] == 2)
        return self.roles[role].sign(message).hex()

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
        self.image.seal(digest)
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

    def verified(self):
        return (self.removed and self.attestor != self.former
                and self.attest(self.attestor[12:].hex()) and self.current()
                and self.saved[1] == self.histories())

    def restored(self, state):
        sites.require(self.duration is None and self.failed_at and self.removed)
        sites.require(self.image.cursor == len(self.image.parts) and self.image.cursor > 0)
        sites.require(canonical(state) == canonical(self.saved[0]) and self.verified())
        self.discard()
        self.outage.clear(self.verified)
        return super().restored(state)

    def ready(self):
        return (self.duration is not None and self.verified()
                and len(self.workers) == 2 and now() < self.window)

    def handback(self):
        sites.require(self.duration is not None and not self.approved and self.ready())
        self.approved = True
        return True

    def permitted(self, cmd):
        if cmd == {"op": "resume"}:
            if self.approved and not self.returned and self.ready():
                self.returned = True
                return True
            return False
        return super().permitted(cmd)

    def handle(self, operation, **fields):
        sites.require(operation != "loss" and self.completed is None)
        if operation == "compare":
            sites.require(self.returned and self.ready())
        actions = dict(role_key=self.role_key, sign_role=self.sign_role, store=self.store,
                       seal=self.seal, recover=self.recover, fetch=self.fetch,
                       handback=self.handback, phase=lambda: "return" if self.removed else "source")
        if operation in actions:
            return actions[operation](**fields)
        return super().handle(operation, **fields)
