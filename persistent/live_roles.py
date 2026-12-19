"""Single-use external decision processes for the isolated 015 qualification only."""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import time

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from persistent import qualification as q
from persistent.custody import signed, token, valid_key
from persistent.endurance import METRICS, number
from persistent.exchange import canonical
from persistent.qualification import PERIOD, WINDOW, SLOT, require

HUMAN = {"operator", "presence", "coordinator"}
DOMAIN = b"openHealthHub/persistent/day/v1\0"
BIND = b"openHealthHub/persistent/staffing/v1\0"
TICKS = WINDOW//PERIOD
SETS = WINDOW//SLOT


def binding(plan, coordinator, heads):
    require(plan.attended == 0 and valid_key(coordinator))
    require(len(heads) == 3 and all(re.fullmatch("[0-9a-f]{40}", h) for h in heads))
    require(all(coordinator not in group.values() for group in plan.keys))
    return {"scope": plan.scope, "start": plan.start, "heads": list(heads), "coordinator": coordinator.hex(),
                "roster": q.roster_hash(plan), "purpose": "015-isolated-synthetic-only",
                "windows": [{r: k.hex() for r, k in row.items()} for row in plan.keys]}


def enrol(data, role):
    require(role in HUMAN)
    return BIND+role.encode()+b"\0"+canonical(data)


def verify(data, proofs):
    plan = q.plan(data["scope"], data["start"], 0,
                  [{r: bytes.fromhex(k) for r, k in row.items()} for row in data["windows"]])
    coordinator = bytes.fromhex(data["coordinator"])
    require(data == binding(plan, coordinator, data["heads"]) and proofs.keys() == HUMAN)
    for role in HUMAN:
        key = coordinator if role == "coordinator" else plan.keys[0][role]
        signed(key, bytes.fromhex(proofs[role]), enrol(data, role))
    return plan


def packet(plan, slot, body):
    data = json.loads(body)
    require(body == canonical(data) and token(data["nonce"]))
    request = data["request"]
    require(body == canonical({"scope": plan.scope, "start": plan.start, "end": plan.end(slot),
                                   "roster": q.roster_hash(plan), "attended": slot == 0,
                                   "nonce": data["nonce"], "request": request}))
    require(number(request["slot"]) and request["slot"] == slot)
    return request


def closure(plan, slot, body, signatures):
    require(slot in (1, 2))
    previous = slot-1
    request = packet(plan, previous, body)
    expected = {"slot": previous, "operation": "close", "tick": slot*TICKS, "interval": slot*SETS, "row": None}
    require(canonical(request) == canonical(expected))
    require(signatures.keys() == plan.keys[previous].keys())
    for role, key in plan.keys[previous].items():
        signed(key, bytes.fromhex(signatures[role]), DOMAIN+role.encode()+b"\0"+body)


def payload(op, slot, tick, interval, row):
    """Check the controller's closed aggregate schema independently at each holder."""
    require(number(tick) and number(interval) and number(slot) and slot < 3)
    if op == "pulse":
        require(tick//TICKS == slot and interval in (tick//60, tick//60+1))
        require(tick % 60 or interval == tick//60)
        expected = q.status(slot, row["backlog"], row["readiness"] == "measuring")
        require(canonical(row) == canonical(expected))
        return
    require(op == "measure" and (tick-1)//TICKS == slot and interval == (tick-1)//60+1)
    require(row.keys() == {"outcome", "capacity"})
    out, cap = row["outcome"], row["capacity"]
    require(out.keys() == METRICS | {"removed", "fenced"} and all(number(out[k]) for k in METRICS))
    require(out["fenced"] is out["removed"] is True and out["backlog"] == 0)
    require(out["receipts"] == out["direct"] == out["reads"] == out["commits"] == 1)
    require(cap.keys() == {"commits", "refused", "decision_limit", "peak_decisions",
                           "peak_commits_per_second", "peak_backlog", "service_ms"})
    require(all(number(v) for v in cap.values()) and cap["refused"] == out["refused"])
    require(cap["commits"] == cap["peak_commits_per_second"] == cap["peak_backlog"] == 1)
    require(0 < cap["service_ms"] <= out["latency_ms"] < SLOT and out["peak_bytes"] > 0)
    require(cap["peak_decisions"] == len(q.Load.sequence) and cap["decision_limit"] == 64)


class Policy:
    """A single slot, enrolled role and allowed sequence. Failure retires authority."""
    def __init__(self, slot, role, public, data, proofs):
        require(number(slot) and slot < 3 and role in q.roles(False))
        require(slot or role != "operator")
        self.plan = verify(data, proofs)
        require(public == self.plan.keys[slot][role])
        self.slot, self.role = slot, role
        self.start = self.plan.start+slot*WINDOW
        self.tick, self.count = slot*TICKS, slot*SETS
        self.ready = self.open = self.dead = False
        self.released = slot == 0
        self.gap = q.suspend_gap()
        self.base = q.elapsed()-q.utc_ms()
        require(q.utc_ms() < self.plan.start)

    def timing(self, due, final=False):
        stamp = q.utc_ms()
        require(abs(q.suspend_gap()-self.gap) <= 10)
        require(abs(q.elapsed()-stamp-self.base) <= 1000)
        require(due-1000 <= stamp < due+PERIOD+1000)
        if self.open:
            require(q.elapsed()-self.origin < due-self.start+PERIOD)
        if not final:
            require(self.start <= stamp < self.start+WINDOW)

    def turnover(self, body, proofs):
        require(not self.dead and self.ready and not self.released)
        self.dead = True
        self.timing(self.start, final=True)
        closure(self.plan, self.slot, body, proofs)
        self.released = True
        self.dead = False

    def check(self, msg):
        require(not self.dead)
        self.dead = True
        prefix = DOMAIN+self.role.encode()+b"\0"
        require(msg.startswith(prefix))
        req = packet(self.plan, self.slot, msg[len(prefix):])
        op = req["operation"]
        if op == "incident":
            require(self.open and self.role in {"operator", "backup"})
            require(req == {"operation": op, "cause": "stall", "recipient": self.role, "slot": self.slot})
            return op
        require(req.keys() == {"operation", "slot", "tick", "interval", "row"})
        tick, count, row = req["tick"], req["interval"], req["row"]
        require(number(tick) and number(count))
        if op == "readiness":
            require(not self.ready and tick == count == 0 and row is None and q.utc_ms() < self.plan.start)
            self.ready = True
        else:
            require(self.ready and self.released and tick == self.tick and count == self.count+(op == "measure"))
            due = self.plan.start+(tick-int(op == "measure"))*PERIOD
            self.timing(due, final=op == "close")
            if op == "open":
                require(not self.open and due == self.start and row is None)
                self.origin = q.elapsed()
                self.open = True
            elif op == "close":
                require(self.open and due == self.start+WINDOW and count == (self.slot+1)*SETS and row is None)
                return op
            else:
                require(self.open)
                payload(op, self.slot, tick, count, row)
                self.tick += int(op == "pulse")
                self.count = count
        self.dead = False
        return op


def volatile_key(stack):
    """Generate inside the role process. Only the public key crosses its channel."""
    key = stack.enter_context(os.fdopen(os.memfd_create("015-volatile"), "w+b"))
    path = f"/proc/self/fd/{key.fileno()}"

    def invoke(*args, extra=()):
        return subprocess.check_output(["/usr/bin/openssl", *args], env={}, timeout=3,
                                       stderr=subprocess.DEVNULL, pass_fds=(key.fileno(), *extra))

    invoke("genpkey", "-algorithm", "ED25519", "-out", path)
    pub = invoke("pkey", "-in", path, "-pubout", "-outform", "DER")

    def sign(msg):
        with os.fdopen(os.memfd_create("015-action"), "w+b") as stream:
            stream.write(msg)
            stream.flush()
            return invoke("pkeyutl", "-sign", "-rawin", "-inkey", path,
                          "-in", f"/proc/self/fd/{stream.fileno()}", extra=(stream.fileno(),))
    return pub, sign


def cleared():
    require(not subprocess.check_output(["docker", "ps", "-aq", "--filter", "name=ohh-015-"], timeout=2))


def holder(channel, slot, role):
    with ExitStack() as stack:
        public, sign = volatile_key(stack)
        channel.sendall(public)
        channel.settimeout(1200)
        data, proofs = json.loads(channel.recv(8192))
        policy = Policy(slot, role, public, data, proofs)
        channel.sendall(b"enrolled")
        while not policy.dead:
            left = (policy.start+WINDOW+2*PERIOD-q.utc_ms())/1000
            channel.settimeout(min(left, 12) if policy.open else left)
            msg = channel.recv(8192)
            require(msg)
            if msg.startswith(b"handoff "):
                body, signatures = json.loads(msg[8:])
                policy.turnover(body.encode(), signatures)
                channel.sendall(b"retired")
                continue
            op = policy.check(msg)
            if role == "observer" and op in ("readiness", "open", "measure", "close"):
                cleared()
            if op == "incident":
                print("015 stalled. Hold and verify independent fencing.", file=sys.stderr, flush=True)
            channel.sendall(sign(msg))


class Fleet:
    def __init__(self):
        self.children, self.keys, self.streams = [], [], [{} for _ in range(3)]

    def __enter__(self):
        try:
            for slot, streams in enumerate(self.streams):
                for role in sorted(q.roles(False)-({"operator"} if not slot else set())):
                    local, other = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
                    streams[role] = local
                    local.settimeout(10)
                    with other:
                        self.children.append(subprocess.Popen(
                            [sys.executable, "-IB", str(Path(__file__).resolve()), str(other.fileno()),
                             str(slot), role], pass_fds=(other.fileno(),), stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL))
            self.keys = [{name: sock.recv(45) for name, sock in row.items()} for row in self.streams]
            pub = [k for row in self.keys for k in row.values()]
            require(len(set(pub)) == 20 and all(valid_key(k) for k in pub))
            return self
        except BaseException:
            self.close()
            raise

    def arm(self, data, proofs):
        verify(data, proofs)
        sockets = [s for row in self.streams for s in row.values()]
        for channel in sockets:
            channel.sendall(canonical([data, proofs]))
        for channel in sockets:
            require(channel.recv(16) == b"enrolled")

    def close(self):
        for row in self.streams:
            for sock in row.values():
                sock.close()
        for process in self.children:
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                process.terminate()
                process.wait(timeout=4)

    def __exit__(self, *unused):
        self.close()


if __name__ == "__main__":
    try:
        with socket.socket(fileno=int(sys.argv[1])) as endpoint:
            holder(endpoint, int(sys.argv[2]), sys.argv[3])
    except Exception:
        raise SystemExit(1) from None
