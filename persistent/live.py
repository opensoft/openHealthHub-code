"""Manual launch on Eagle. Strict installed inputs and the unmodified, single-origin day."""
from contextlib import ExitStack
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import re
import select
import socket
import subprocess
import sys
import threading
import time
from types import SimpleNamespace

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from persistent import qualification as q
from persistent.custody import signed, token
from persistent.exchange import canonical
from persistent.live_roles import HUMAN, Fleet, binding, cleared, closure, enrol, verify
from persistent.profile_contact import NODE, NODE_HASH
from persistent.qualification import require

DESK = Path(__file__).with_name("live_desk.cjs")
DIGEST = "335514fecedd00f14dd7fdbb3ebcd9e625b3b25526823a4fb2e4cd75447dd737"


def program(scope, heads):
    require(token(scope) and len(heads) == 3 and all(re.fullmatch("[0-9a-f]{40}", h) for h in heads))
    require(sha256(NODE.read_bytes()).hexdigest() == NODE_HASH)
    source = DESK.read_bytes()
    require(sha256(source).hexdigest() == DIGEST)
    config = {"scope": scope, "heads": heads, "limit": q.utc_ms()+900000}
    return source.decode()+"\nliveDesk("+canonical(config).decode()+")\n"


def port(row):
    require(row.keys() == {"port"} and type(row["port"]) is int and 1024 <= row["port"] <= 65535)
    return row["port"]


def reason(row):
    allowed = ("hidden-page", "clock", "disconnected", "declined", "browser", "bridge", "expired")
    if type(row) is dict and row.keys() == {"hold"} and row["hold"] in allowed:
        return row["hold"]
    return "channel"


def frame(stream):
    data = stream.readline(8193)
    require(0 < len(data) <= 8192 and data.endswith(b"\n"))
    result = json.loads(data)
    require(type(result) is dict)
    return result


def prepare(scope, heads, keys, humans):
    require(humans.keys() == HUMAN and [len(s) for s in keys] == [6, 7, 7])
    roster = [dict(row) for row in keys]
    roster[0].update({r: bytes.fromhex(humans[r]) for r in ("operator", "presence")})
    start = (q.utc_ms()//1000+181)*1000
    plan = q.plan(scope, start, 0, roster)
    return binding(plan, bytes.fromhex(humans["coordinator"]), heads)


class Interlock:
    """Loss during staging also blocks an eventual start."""
    def __init__(self):
        self.lost = threading.Event()
        self.lock = threading.Lock()
        self.fence = None

    def attach(self, fence):
        with self.lock:
            require(not self.lost.is_set() and self.fence is None)
            self.fence = fence

    def trip(self):
        with self.lock:
            if not self.lost.is_set():
                self.lost.set()
                if self.fence is not None:
                    self.fence()


class Relay:
    def __init__(self):
        self.pending = {}
        self.sockets = {}
        self.interlock = Interlock()
        self.done = threading.Event()
        self.mutex = threading.Lock()

    def send(self, **row):
        with self.mutex:
            line = canonical(row)+b"\n"
            require(self.child.stdin.write(line) == len(line))
            self.child.stdin.flush()

    def reply(self, result):
        require(result.keys() == {"role", "signature"} and result["role"] in self.pending)
        role = result["role"]
        msg = self.pending.pop(role)
        signature = bytes.fromhex(result["signature"])
        signed(self.schedule.keys[0][role], signature, msg)
        require(self.sockets[role].send(signature) == 64)

    def dispatch_one(self, source, roles):
        if source is self.child.stdout:
            row = frame(source)
            if "hold" in row:
                print("Bridge held", reason(row), flush=True)
                raise ValueError("closed")
            self.reply(row)
        else:
            role = roles[source]
            msg = source.recv(4096)
            require(msg and role not in self.pending)
            self.pending[role] = msg
            self.send(role=role, msg=msg.decode("ascii"))

    def dispatch(self):
        try:
            roles = {s: r for r, s in self.sockets.items()}
            while not self.done.is_set():
                ready, _, _ = select.select([self.child.stdout, *roles], [], [], .2)
                for source in ready:
                    if self.done.is_set():
                        return
                    self.dispatch_one(source, roles)
        except Exception:
            if not self.done.is_set():
                print("Live role channel lost. Hold.", flush=True)
                self.interlock.trip()
        finally:
            self.close_channels()

    def close_channels(self):
        for pipe in self.sockets.values():
            pipe.close()

    def retire(self):
        require(not self.pending and not self.interlock.lost.is_set())
        self.done.set()
        self.send(retired=True)
        self.thread.join(timeout=1)
        require(not self.thread.is_alive() and self.child.wait(timeout=2) == 0)

    def cleanup(self):
        self.done.set()
        if self.child.poll() is None:
            self.child.stdin.close()
            try:
                self.child.wait(timeout=2)
            except subprocess.TimeoutExpired:
                self.child.terminate()
                self.child.wait(timeout=5)
        if hasattr(self, "thread"):
            self.thread.join(timeout=3)
            require(not self.thread.is_alive())

    def connect(self, stack, fleet, scope, heads):
        raise ValueError("live channel retired")


def iso(ms):
    return datetime.fromtimestamp(ms/1000, timezone.utc).isoformat()


class Shifts(q.Roster):
    """Only the retiring, verified group can release the next independent group."""
    def __init__(self, plan, streams, bridge):
        super().__init__(plan, streams)
        self.bridge = bridge
        self.outgoing = None

    def exchange(self, challenge, deadline):
        proofs = super().exchange(challenge, deadline)
        if json.loads(challenge.body)["request"]["operation"] == "close":
            self.outgoing = challenge, {k: v.hex() for k, v in proofs.items()}
        return proofs

    def retire(self, slot):
        require(self.outgoing is not None and self.outgoing[0].used and self.slot == slot)
        challenge, proofs = self.outgoing
        self.outgoing = None
        if slot < 2:
            closure(self.schedule, slot+1, challenge.body, proofs)
        if slot == 0:
            self.bridge.retire()
        super().retire(slot)
        if slot < 2:
            message = b"handoff "+canonical([challenge.body.decode(), proofs])
            pipes = self.channels[self.slot].pipes
            for sock in pipes:
                sock.settimeout(1)
                sock.sendall(message)
            for sock in pipes:
                require(sock.recv(16) == b"retired")
        print("Verified closure", slot+1, iso(q.utc_ms()), flush=True)


class ReportingStop:
    def __init__(self, guardian, bridge):
        self.guardian = guardian
        self.bridge = bridge
        self.pulses = 0

    def __getattr__(self, name):
        return getattr(self.guardian, name)

    def beat(self, deadline):
        self.guardian.beat(deadline)
        self.pulses += 1
        if self.pulses == 1:
            self.bridge.send(status="started")
        if self.pulses % 60 == 1:
            print("Verified pulse", self.pulses, iso(q.utc_ms()), flush=True)


def run_day(source):
    raise ValueError("attended qualification retired")


if __name__ == "__main__":
    try:
        require(len(sys.argv) == 2)
        print(json.dumps(run_day(Path(sys.argv[1]).absolute()), sort_keys=True))
    except Exception as error:
        import traceback
        while error is not None:
            print(type(error).__name__, [(Path(f.filename).name, f.lineno)
                  for f in traceback.extract_tb(error.__traceback__)[-6:]], flush=True)
            error = error.__context__
        raise SystemExit("Qualification held. Verify cleanup. No elapsed credit.") from None
