"""Interactive local handoff only. No listener, session persistence or attendance issuer."""
from base64 import b64encode
from contextlib import ExitStack
from hashlib import sha256
import json
from pathlib import Path
import secrets
import socket
import subprocess
import sys

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from persistent.qualification import (Plan, Roster, canonical, elapsed, plan, require,
                                      signed, token, valid_key)
from persistent.synthetic import Signer

DOMAIN = b"openHealthHub/persistent/handoff-only/v1\0"
LIMIT = 420000
ROLES = ("coordinator", "operator", "presence")
DISPLAY = {
    "coordinator": ("engineer001", "Local coordinator",
                    "Confirm that you are here to coordinate the local channels. Then hand control to Brett for the operator check."),
    "operator": ("Brett", "First shift operator",
                 "Confirm that you are here for the first shift. Then hand control back to engineer001 for the independent witness check."),
    "presence": ("engineer001", "Attendance witness",
                 "Confirm that you are here for the witness check. This is separate from coordination. It does not attest to a completed shift."),
}
WINDOWS = Path("/mnt/c/Program Files/PowerShell/7/pwsh.exe")
SHELL_HASH = "d654a4b483453f5dde56c8529100387e3996023dce1c4b414156fdc0cc44b734"


def fingerprint(key):
    return sha256(key).hexdigest()


def inspect_contact(role, key, scope, data):
    require(role in ROLES and valid_key(key) and token(scope) and type(data) is bytes
            and len(data) < 2048 and data.startswith(DOMAIN))
    body = json.loads(data[len(DOMAIN):])
    require(type(body) is dict and set(body) == {"role","scope","purpose","slot","keys","nonce"})
    require(body["role"] == role and body["scope"] == scope and body["purpose"] == "contact"
            and type(body["slot"]) is int and body["slot"] == 0 and token(body["nonce"]))
    keys = body["keys"]
    require(type(keys) is dict and set(keys) == set(ROLES) and all(token(k) for k in keys.values())
            and len(set(keys.values())) == len(ROLES) and keys[role] == fingerprint(key))
    require(DOMAIN+canonical(body) == data)
    return True


class Contact:
    def __init__(self, scope, keys):
        require(token(scope) and type(keys) is dict and set(keys) == set(ROLES))
        require(all(valid_key(k) for k in keys.values()) and len(set(keys.values())) == 3)
        self.keys = keys.copy()
        self.scope = scope
        self.deadline = elapsed()+LIMIT
        self.cursor = 0
        self.held = False
        self.nonce = secrets.token_hex(32)

    def pending(self):
        require(not self.held and self.cursor < len(ROLES) and elapsed() < self.deadline)
        return ROLES[self.cursor]

    def message(self, role):
        require(self.pending() == role)
        return DOMAIN+canonical(dict(role=role, purpose="contact", slot=0, nonce=self.nonce,
                                     scope=self.scope, keys={k:fingerprint(v) for k,v in self.keys.items()}))

    def confirm(self, role, proof):
        try:
            data = self.message(role)
            signed(self.keys[role], proof, data)
            require(elapsed() < self.deadline)
            self.cursor += 1
        except Exception:
            self.held = True
            raise

    def summary(self):
        require(not self.held and self.cursor == len(ROLES) and elapsed() < self.deadline)
        return dict(contacts=self.cursor, grants=0, attendance=False, qualification_seconds=0)


def check_channels(schedule, streams):
    """Verify already enrolled, separately operated channels without opening any window."""
    require(type(schedule) is Plan and schedule.attended == 0 and type(streams) is list)
    schedule = plan(schedule.scope, schedule.start, schedule.attended, schedule.keys)
    link = Roster(schedule, streams)
    try:
        require(link.ready() and link.slot == 0)
        return dict(ready=22, grants=0, attendance=False, qualification_seconds=0)
    finally:
        link.close()


def exchange(record, pipes):
    with ExitStack() as stack:
        for endpoint in pipes.values():
            stack.callback(endpoint.close)
        require(set(pipes) == set(ROLES))
        for role in ROLES:
            channel = pipes[role]
            channel.settimeout(135)
            data = record.message(role)
            require(channel.send(data) == len(data))
            record.confirm(role,channel.recv(65))
            channel.close()
        return record.summary()


def prompt(role, scope, packet):
    require(role in DISPLAY and token(scope))
    name, title, description = DISPLAY[role]
    marker = json.loads(packet[len(DOMAIN):])["keys"][role]
    require(token(marker))
    values = {"WHO": name+"   /   "+title, "NAME":name, "PURPOSE":description,
              "STEP":str(ROLES.index(role)+1), "SET":scope[:12], "KEY":marker[:12]}
    template = Path(__file__).with_name("handoff.ps1").read_text()
    for key, value in values.items():
        template = template.replace("%"+key+"%",value)
    require(fingerprint(WINDOWS.read_bytes()) == SHELL_HASH)
    command = b64encode(template.encode("utf-16-le")).decode()
    result = subprocess.run([str(WINDOWS), "-NoLogo", "-NoProfile", "-NonInteractive",
                             "-STA", "-WindowStyle", "Hidden", "-EncodedCommand", command],
                            stdin=subprocess.DEVNULL, capture_output=True, timeout=130)
    require(result.returncode == 0 and result.stdout.strip() == b"confirmed" and not result.stderr)


def holder(channel, role, scope):
    require(role in ROLES and token(scope))
    with ExitStack() as stack:
        signer = Signer(stack)
        channel.settimeout(LIMIT/1000)
        require(channel.send(signer.public) == 44)
        packet = channel.recv(2048)
        require(inspect_contact(role, signer.public, scope, packet))
        prompt(role, scope, packet)
        require(channel.send(signer.sign(packet)) == 64)


def local(scope):
    require(token(scope))
    clients, keys, children = {}, {}, []
    with ExitStack() as stack:
        for role in ROLES:
            client, endpoint = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            with endpoint:
                child = subprocess.Popen([sys.executable, "-IB", str(Path(__file__).resolve()),
                                          str(endpoint.fileno()), role, scope],
                                         pass_fds=(endpoint.fileno(),), stdin=subprocess.DEVNULL,
                                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                children.append(stack.enter_context(child))
            clients[role] = stack.enter_context(client)
            client.settimeout(6)
            keys[role] = client.recv(45)
        result = exchange(Contact(scope,keys),clients)
        require(all(child.wait(timeout=5) == 0 for child in children))
        return result


if __name__ == "__main__":
    try:
        require(len(sys.argv) == 4)
        with socket.socket(fileno=int(sys.argv[1])) as endpoint:
            holder(endpoint, *sys.argv[2:])
    except Exception:
        raise SystemExit(1) from None
