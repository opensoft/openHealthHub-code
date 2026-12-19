"""Isolated test holders. Each actor owns one volatile key and one private pipe."""
from contextlib import ExitStack
import json
from pathlib import Path
import secrets
import socket
import subprocess
import sys

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from persistent.custody import signed, token, valid_key
from persistent.exchange import canonical, digest
from persistent.qualification import elapsed, require, wait_until
from persistent.simulation import Schedule

ROLES = ("source", "destination", "approver", "operator", "observer", "stop", "backup")
DOMAIN = b"openHealthHub/015/synthetic-window/v1\0"


def inventory(keys):
    require(len(keys) == 3 and all(set(row) == set(ROLES) for row in keys))
    unique = {key for row in keys for key in row.values()}
    require(len(unique) == 21 and all(valid_key(k) for k in unique))


def check(keys, packet, proofs):
    require(set(proofs) == set(ROLES))
    for role in ROLES:
        signed(keys[role], bytes.fromhex(proofs[role]), DOMAIN+canonical([role, packet]))


def transfer(bound, keys, slot, receipt):
    if slot == 0:
        require(receipt is None)
        return
    packet, proofs = receipt
    require(packet["slot"] == slot-1 and packet["op"] == "close"
            and packet["scope"] == bound and token(packet["outcome"]))
    check(keys[slot-1], packet, proofs)


class Policy:
    """Each child checks its own scope, schedule, sequence and predecessor."""
    def __init__(self, slot, role, public, config):
        self.slot = slot
        bound, rows = config
        self.keys = [{k:bytes.fromhex(v) for k, v in row.items()} for row in rows]
        inventory(self.keys)
        require(self.keys[slot][role] == public)
        require(all(token(bound[k]) for k in ("installation", "candidate", "run")))
        require(bound["trust"] == digest(rows))
        self.bound = bound
        self.plan = Schedule(bound["kind"])
        self.start = bound["origin"]+slot*self.plan.window
        self.end = self.start+self.plan.window
        self.last = "new"
        self.index = slot*self.plan.count//3
        self.generation = 0
        self.used = set()

    def accept(self, packet, prior):
        op = packet["op"]
        require(self.start <= elapsed() < self.end and packet["slot"] == self.slot
                and packet["scope"] == self.bound and packet["kind"] == self.plan.kind
                and packet["candidate"] == self.bound["candidate"]
                and packet["installation"] == self.bound["installation"]
                and token(packet["nonce"]) and packet["nonce"] not in self.used
                and packet["expires"] == self.end and packet["index"] == self.index)
        self.used.add(packet["nonce"])
        generation = packet["generation"]
        require(type(generation) is int and generation > 0)
        if op == "open":
            require(self.last == "new")
            transfer(self.bound, self.keys, self.slot, prior)
            require(generation == (prior[0]["generation"]+1 if prior else 1))
        elif op == "pulse":
            require(self.last in ("open", "retire", "complete"))
            require(generation == self.generation + int(self.last == "retire"))
            left, right, slot = self.plan.bounds(self.index)
            require(slot == self.slot and left <= elapsed()-self.bound["origin"] < right)
        elif op in ("retire", "complete"):
            require(self.last == "pulse" and generation == self.generation
                    and token(packet["outcome"]))
            self.index += 1
        else:
            require(op == "close" and self.last == "retire" and token(packet["outcome"])
                    and generation == self.generation and self.index*5000+self.bound["origin"] == self.end)
        self.last, self.generation = op, generation


def serve(pipe, slot, role):
    from persistent.synthetic import Signer
    with ExitStack() as stack:
        key = Signer(stack)
        pipe.sendall(key.public)
        pipe.settimeout(600)
        policy = Policy(slot, role, key.public, json.loads(pipe.recv(8192)))
        pipe.sendall(b"bound")
        while policy.last != "close":
            pipe.settimeout(max(.001, (policy.end-elapsed())/1000))
            packet, prior = json.loads(pipe.recv(16384))
            policy.accept(packet, prior)
            signature = key.sign(DOMAIN+canonical([role, packet]))
            require(elapsed() < policy.end)
            pipe.sendall(signature)


class Holders:
    def __init__(self):
        self.keys, self.pipes, self.children = [], [], []
        self.failed = self.active = False
        self.bound = self.receipt = None
        self.slot = self.index = self.generation = 0

    def __enter__(self):
        try:
            for slot in range(3):
                keys, pipes = {}, {}
                self.pipes.append(pipes)
                self.keys.append(keys)
                for role in ROLES:
                    parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
                    parent.settimeout(4)
                    pipes[role] = parent
                    with child:
                        self.children.append(subprocess.Popen(
                            [sys.executable, "-IB", str(Path(__file__).resolve()),
                             str(child.fileno()), str(slot), role],
                            pass_fds=(child.fileno(),), env={}, stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
            for slot, pipes in enumerate(self.pipes):
                for role, pipe in pipes.items():
                    self.keys[slot][role] = pipe.recv(64)
            inventory(self.keys)
            return self
        except BaseException:
            self.close()
            raise

    def arm(self, candidate, installation, kind):
        require(self.bound is None and token(candidate) and token(installation))
        self.plan = Schedule(kind)
        rows = [{k:v.hex() for k, v in row.items()} for row in self.keys]
        self.origin = elapsed()+250
        self.bound = {"kind": kind, "candidate": candidate, "installation": installation,
                          "origin": self.origin, "trust": digest(rows), "run": secrets.token_hex(32)}
        for pipes in self.pipes:
            for pipe in pipes.values():
                pipe.sendall(canonical([self.bound, rows]))
        for pipes in self.pipes:
            for pipe in pipes.values():
                require(pipe.recv(16) == b"bound")
        require(elapsed() < self.origin)
        wait_until(self.origin)

    def verify(self, packet, proofs):
        try:
            require(packet["scope"] == self.bound and packet["slot"] == self.slot)
            check(self.keys[self.slot], packet, proofs)
            return True
        except (ValueError, TypeError, KeyError, IndexError):
            return False

    def current(self, slot):
        if self.failed or not self.active or slot != self.slot or slot >= 3:
            return False
        start = self.origin+slot*self.plan.window
        return (start <= elapsed() < start+self.plan.window
                and all(p.poll() is None for p in self.children[7*slot:]))

    def command(self, op, slot, generation, outcome=None):
        try:
            require(not self.failed and self.bound and slot == self.slot < 3)
            require(op == "open" or self.current(slot))
            end = self.origin+(slot+1)*self.plan.window
            packet = {"scope": self.bound, "candidate": self.bound["candidate"], "kind": self.plan.kind,
                          "installation": self.bound["installation"], "nonce": secrets.token_hex(32),
                          "slot": slot, "op": op, "index": self.index, "expires": end,
                          "generation": generation, "outcome": outcome}
            request = canonical([packet, self.receipt if op == "open" else None])
            pipes = self.pipes[slot]
            for pipe in pipes.values():
                pipe.sendall(request)
            proofs = {k:pipe.recv(128).hex() for k, pipe in pipes.items()}
            require(self.verify(packet, proofs) and elapsed() < end)
            self.generation = generation
            return packet, proofs
        except (OSError, ValueError, subprocess.SubprocessError):
            self.failed = True
            raise ValueError("synthetic authority withheld") from None

    def opening(self, slot):
        self.command("open", slot, self.generation+1)
        self.active = True
        require(self.current(slot))

    def pulse(self, index, generation):
        if index != self.index:
            self.failed = True
        return self.command("pulse", self.slot, generation)

    def complete(self, outcome, fenced):
        self.command("retire" if fenced else "complete", self.slot, self.generation, outcome)
        self.index += 1
        if self.index*5000 % self.plan.window == 0:
            self.receipt = self.command("close", self.slot, self.generation, outcome)
            self.active = False
            for p in self.children[7*self.slot:7*(self.slot+1)]:
                require(p.wait(timeout=1) == 0)
            self.slot += 1

    def close(self):
        self.failed = True
        for pipes in self.pipes:
            for pipe in pipes.values():
                pipe.close()
        for child in self.children:
            try:
                child.wait(timeout=1)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=3)

    def __exit__(self, *unused):
        self.close()


if __name__ == "__main__":
    try:
        with socket.socket(fileno=int(sys.argv[1])) as channel:
            serve(channel, int(sys.argv[2]), sys.argv[3])
    except Exception:
        raise SystemExit(1) from None
