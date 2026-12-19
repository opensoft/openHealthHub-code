"""Disposable synthetic role holders. Private keys live only in their owning child."""
from contextlib import ExitStack
from hashlib import sha256
import json
import os
from pathlib import Path
import socket
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent)]
from persistent.custody import REQUEST, ROSTER, ROLES, Credential, token, require
from trial_signer import TrialSigner

PREFIX = b"openHealthHub/persistent/"
HOLDERS = {"issuer", "vault", "release", "installer", "operator", "editor",
           "source", "destination", "approver", "observer", "fence"}


class Policy:
    def __init__(self, role, approval=None):
        self.approval = approval
        require(role in HOLDERS)
        self.role = role
        self.rows = self.release = None

    def accept_roster(self, message):
        require(message.startswith(ROSTER))
        data = json.loads(message[len(ROSTER):])
        require(data.keys() == {"roles", "challenge"} and token(data["challenge"]))
        rows = data["roles"]
        require(rows.keys() == ROLES)
        scope = rows["worker"]["scope"]
        if self.rows != rows:
            for role, row in rows.items():
                Credential.read(row, scope, role)
            if self.rows is not None:
                prior = self.rows["worker"]
                change = {"generation": prior["generation"]+1, "key": rows["worker"]["key"]}
                require(change["key"] not in {row["key"] for row in self.rows.values()})
                require(rows == self.rows | {"worker": prior | change})
            self.rows = rows

    def accept_release(self, message):
        domain = PREFIX + b"profile/v1\0"
        if message.startswith(domain):
            require(self.release is None)
            payload = message[len(domain):]
            digest = sha256(payload).hexdigest()
            require(self.approval == {"profile": digest, "guide": json.loads(payload)["members"]["operator.md"]})
            self.release = digest
        else:
            bound = PREFIX + b"enrollment/v1\0"
            require(self.release and message.startswith(bound))
            require(json.loads(message[len(bound):])["scope"] == self.release)

    def accept(self, message):
        if self.role in ("issuer", "vault"):
            return self.accept_roster(message)
        if self.role == "release":
            return self.accept_release(message)
        if message.startswith(REQUEST):
            require(json.loads(message[len(REQUEST):])["role"] == self.role)
            return
        if self.role == "observer" and message.startswith(PREFIX+b"recovery/v1\0"):
            return
        if self.role == "fence" and message.startswith(PREFIX+b"stop/v1\0"):
            return
        domain = PREFIX+b"writer/v1\0"
        require(message.startswith(domain))
        op = json.loads(message[len(domain):])["command"]["op"]
        single = {"pause":"operator", "fence":"fence", "unlink":"source",
                  "revoke":"source", "retire":"destination"}
        require(single[op] == self.role if op in single else
                self.role in ("operator","approver","observer","source","destination"))


def serve(fd, role, mode):
    with socket.socket(fileno=fd) as channel, ExitStack() as stack:
        policy = Policy(role, json.loads(channel.recv(1024)))
        if mode == "external":
            from persistent.synthetic import Signer
            signer = Signer(stack)
        else:
            require(mode == "target")
            signer = TrialSigner(stack)
        store = stack.enter_context(os.fdopen(os.memfd_create("state"), "w+b"))
        # The public binding is observable separately from its signing context.
        store.write(signer.public)
        store.flush()
        channel.sendall(signer.public + store.fileno().to_bytes(4,"big"))
        while message := channel.recv(65537):
            require(len(message) <= 65536)
            try:
                policy.accept(message)
                channel.sendall(signer.sign(message))
            except (KeyError, TypeError, ValueError):
                channel.sendall(b"held")


class Custodian:
    native_rosters = True

    def __init__(self, stack, role, *, external=False, approval=None):
        require(role in HOLDERS)
        parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self.channel = stack.enter_context(parent)
        self.channel.settimeout(2)
        with child:
            self.process = subprocess.Popen([sys.executable,"-IB",str(Path(__file__).resolve()),
                                             str(child.fileno()), role, "external" if external else "target"], pass_fds=(child.fileno(),),
                                            stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
                                            stderr=subprocess.DEVNULL)
        stack.callback(self.close)
        self.channel.sendall(json.dumps(approval).encode())
        frame = self.channel.recv(49)
        require(len(frame) == 48)
        self.public = frame[:44]
        self.handle = Path("/proc")/str(self.process.pid)/"fd"/str(int.from_bytes(frame[44:],"big"))

    def resources(self):
        require(self.process.poll() is None and self.handle.read_bytes() == self.public)
        resources = {"identity": self.process.pid, "store": self.handle.stat().st_ino,
                         "namespace": os.fstat(self.channel.fileno()).st_ino, "trust": self.public.hex()}
        return {k:sha256(f"{k}/{v}".encode()).hexdigest() for k,v in resources.items()}

    def sign(self, message):
        require(type(message) is bytes and 0 < len(message) <= 65536 and self.process.poll() is None)
        self.channel.sendall(message)
        result = self.channel.recv(65)
        require(len(result) == 64)
        return result

    def close(self):
        self.channel.close()
        try:
            require(self.process.wait(timeout=2) == 0)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()
            raise ValueError("holder did not retire") from None


if __name__ == "__main__":
    serve(int(sys.argv[1]), sys.argv[2], sys.argv[3])
