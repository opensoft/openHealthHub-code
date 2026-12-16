"""External black-box operator for local synthetic qualification only."""
from contextlib import contextmanager
import json
import os
import select
import subprocess as sp
import time
from uuid import uuid4

import sandbox
import seal
from test_configuration import provision

ROOT = "/run/openhealthhub"
STOP = ("timeout", "-s", "KILL", "600", "sleep", "630")
VIEW = """
from pathlib import Path
import hashlib, json, os
root = Path('/run/openhealthhub')
def digest(data):
    return hashlib.sha256(data).hexdigest()
def out(value):
    print(json.dumps(value))
def snapshot():
    return {str(p.relative_to(root)): [p.lstat().st_mode,
            digest(p.read_bytes()) if p.is_file() and not p.is_symlink() else '']
            for p in root.rglob('*')}
"""
REFUSALS = {"missing": "prerequisite", "wrong": "prerequisite", "signature": "signature",
            "signer": "signer", "digest": "digest", "artifact": "digest", "target": "identity",
            "keys": "reference", "configuration": "configuration", "cross-site": "identity"}


def check(ok, message):
    if not ok:
        raise AssertionError(message)


def output(*args):
    return sp.check_output(["docker", *args], stderr=sp.DEVNULL, timeout=30)


def stop_client(process, limit):
    try:
        process.stdin.close()
        return process.wait(timeout=limit)
    except (sp.TimeoutExpired, OSError):
        process.kill()
        process.wait()
        raise


def read(process):
    deadline = time.monotonic() + 20
    line = bytearray()
    while not line.endswith(b"\n"):
        remain = deadline - time.monotonic()
        check(remain > 0 and select.select([process.stdout], [], [], remain)[0], "supervisor deadline")
        block = os.read(process.stdout.fileno(), 65536-len(line))
        check(block, "supervisor frame")
        line.extend(block)
    check(line.count(b"\n") == 1, "multiple supervisor frames")
    result = json.loads(line)
    if "error" in result:
        raise AssertionError("supervisor refusal " + result["error"])
    return result


def response(data, refuse):
    check(data.count(b"\n") == 1 and data.endswith(b"\n"), "single reply")
    try:
        value = json.loads(data)
    except (ValueError, RecursionError):
        raise AssertionError("invalid operator response") from None
    check(isinstance(value, dict) and seal.encode(value)+b"\n" == data, "canonical reply")
    if refuse:
        categories = set(REFUSALS.values()) | {"isolation", "ownership", "release", "busy"}
        check(value.keys() == {"error"} and value["error"] in categories, "unexpected refusal")
        return value
    state = value.get("state")
    check(state in ("empty", "reserved", "staged", "initialized", "installed", "removing", "planned"),
          "operator state")
    fields = {"version", "schema", "state"}
    if state == "planned":
        fields.update(("plan", "release", "purpose"))
        check(value.get("purpose") == "billing", "purpose")
        for field in ("release", "plan"):
            seal.material(value.get(field), 32, "identity")
    check(value.keys() == fields and value["version"] == seal.VERSION and
          seal.encode(value["schema"]) == b"1", "operator response")
    return value


def inspect(identity, host):
    info, = json.loads(output("inspect", identity))
    control = info["HostConfig"]
    check(info["State"]["Running"] and info["Image"] == "sha256:"+seal.RUNTIME, "image")
    check(info["Config"]["Hostname"] == host and info["Config"]["User"] == "65534:65534", "user")
    check(control["AutoRemove"] and control["ReadonlyRootfs"] and not control["Binds"], "mounts")
    work = info["Config"]["WorkingDir"]
    check(work != ROOT and all("mode=0700" in mount for mount in control["Tmpfs"].values()), "private")
    check(set(control["Tmpfs"]) == {work, ROOT} and
          all(m["Type"] == "tmpfs" for m in info["Mounts"]), "volumes")
    check(control["LogConfig"]["Type"] == "none" and control["CapDrop"] == ["ALL"] and
          control["NetworkMode"] == "none" and not control["PortBindings"], "external")
    check(control["Memory"] == control["MemorySwap"] == 768 << 20 and
          control["PidsLimit"] == 256, "bounds")


@contextmanager
def private(data, trust, bootstrap, inputs):
    host = "ohh-" + uuid4().hex
    image = sandbox.image("target")
    identity = sp.check_output([*sandbox.profile("target"), "-d", "--hostname", host,
                                "--name", "ohh-012-"+uuid4().hex, image, *STOP],
                               timeout=20, stderr=sp.DEVNULL).decode().strip()
    try:
        inspect(identity, host)
        machine = Target(identity, host, data, trust, bootstrap, inputs)
        try:
            yield machine
        finally:
            machine.discard()
    finally:
        try:
            output("kill", identity)
        finally:
            for _ in range(30):
                if not output("ps", "-aq", "--filter", "id="+identity):
                    break
                time.sleep(0.2)
            else:
                raise AssertionError("remaining target")


class Target:
    def __init__(self, identity, host, data, trust, bootstrap, inputs):
        self.id = identity
        self.data, self.trust, self.bootstrap, self.inputs = data, trust, bootstrap, inputs
        self.metadata, self.files = seal.verify(data, **trust)
        check(self.files["seal.py"] == bootstrap, "trusted bootstrap differs")
        namespaces = self.view("out([os.readlink('/proc/self/ns/'+n) for n in ('net','pid','mnt','ipc')])")
        self.identity = seal.digest_of(seal.encode([host, *namespaces]))

    def discard(self):
        self.plan, self.keys = None, None

    def provision(self, scope):
        self.plan, self.keys = provision(self.identity, self.trust["digest"], scope)

    def view(self, code):
        return json.loads(output("exec", self.id, "python3", "-IB", "-c", VIEW+code))

    def empty(self):
        return self.view("""
out(not list(root.iterdir()) and all(not Path(name).exists()
    for name in ('/suite', '/tests', '/build', '/usr/local/cargo', '/tmp/.cache')))
""")

    def snapshot(self):
        return self.view("out(snapshot())")

    def quiet(self):
        return self.view("""
out(not os.path.lexists(Path.cwd()/'source') and not any(
    p.read_text().strip() in {'postgres', 'recovery'} for p in Path('/proc').glob('[0-9]*/comm')))
""")

    def executable(self):
        return self.view("""
exe, = [p.parent/'exe' for p in Path('/proc').glob('[0-9]*/comm') if p.read_text().strip() == 'recovery']
out(digest(exe.read_bytes()))
""")

    def fingerprints(self):
        return frozenset(seal.digest_of(bytes.fromhex(v)) for v in self.keys["keys"].values())

    def identities(self):
        observed = self.view("""
home = root/"exchange"
out({"ledger": digest((home/"data/global/pg_control").read_bytes()[:8]),
     "witness": digest((home/"journal/witness").read_bytes())})
""")
        binding = self.plan["binding"]
        keys = self.fingerprints()
        check(len(keys) == 10, "role separation")
        return observed | {"target": self.identity, "keys": keys,
                           "peer": binding["destination_id"], "scope": binding["tenant_id"],
                           "manifest": seal.digest_of(seal.encode(self.metadata)),
                           "release": self.trust["digest"], "executable": self.metadata["sha256"][seal.BINARY]}

    def inventory(self):
        observed = self.view("""
directory = root/'exchange/release'
out({str(p.relative_to(directory)): digest(p.read_bytes()) for p in directory.rglob('*') if p.is_file()})
""")
        return observed == self.metadata["sha256"]

    def packet(self, action, *, plan=None, keys=None, auth=None, data=None, inputs=None):
        bundle = self.data if data is None else data
        raw = seal.encode(self.plan if plan is None else plan)
        store = seal.encode(self.keys if keys is None else keys)
        header = dict(self.trust if auth is None else auth, action=action, size=len(bundle),
                      plan=len(raw), store=len(store), inputs=self.inputs if inputs is None else inputs)
        return seal.encode(header)+b"\n"+bundle+raw+store

    def argv(self):
        return ["docker", "exec", "-i", self.id, "python3", "-IBu", "-c", self.bootstrap.decode()]

    def command(self, action, *, refuse=False, **changes):
        result = sp.run(self.argv(), input=self.packet(action, **changes),
                        timeout=50, capture_output=True, check=False)
        check(not result.stderr and result.stdout, "installer diagnostics")
        check(result.returncode == int(refuse), "operator exit")
        value = response(result.stdout, refuse)
        if action == "remove" and not refuse:
            check(value["state"] == "empty", "removal incomplete")
            self.discard()
        return value

    def start(self):
        packet = self.packet("start")
        proc = sp.Popen(self.argv(), stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.DEVNULL)
        try:
            proc.stdin.write(packet)
            proc.stdin.flush()
            return proc
        except (OSError, ValueError):
            try:
                stop_client(proc, 15)
            finally:
                proc.stdout.close()
            raise

    @staticmethod
    def expected(key):
        return REFUSALS[key]

    def negative(self, key):
        cases = {"missing": {"inputs": {}}, "wrong": {"inputs": self.inputs | {"chart": []}},
                 "signature": {"auth": self.trust | {"signature": "00"*64}},
                 "signer": {"auth": self.trust | {"signer": "00"*44}},
                 "digest": {"auth": self.trust | {"digest": "00"*32}},
                 "artifact": {"data": self.data[:-1]+b"!"},
                 "target": {"plan": self.plan | {"target": "00"*32}},
                 "configuration": {"plan": self.plan | {"grant": True}},
                 "cross-site": {"keys": self.keys | {"target": "00"*32}}}
        values = self.keys["keys"].copy()
        values[self.plan["roles"]["source"]] = values[self.plan["roles"]["destination"]]
        cases["keys"] = {"keys": self.keys | {"keys": values}}
        return self.command("apply", refuse=True, **cases[key])
