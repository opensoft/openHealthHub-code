"""Black-box package drill. Synthetic provisioning stays outside the distribution."""
from base64 import b64decode
from contextlib import contextmanager
import hmac
from importlib.util import module_from_spec
import os
from zipfile import ZipFile
from zipimport import zipimporter
from pathlib import Path
import sys
from uuid import uuid4

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent/"recovery")]
import build_release
import seal
import target
from rehearse import Runbook, receipt, sites
from inputs import LOCK

check = target.check


class Live(Runbook):
    def __init__(self, peers, binding, operator, frame=None):
        super().__init__(peers, binding, None)
        self.operator = operator
        self.envelope = frame
        self.row = None

    def open(self):
        check(self.hub is None, "already started")
        self.hub = self.operator.start()
        self.row = target.read(self.hub)
        return self.row

    def stop(self):
        if self.hub is not None:
            peer, self.hub = self.hub, None
            with peer:
                check(target.stop_client(peer, 35) == 0, "shutdown")

    def current(self):
        if self.voting:
            return self.relay.call(self.peers[0], "authority", binding=self.binding) is True
        return sites.authority(self.peers, [self.binding], self.binding)

    def key(self, actor):
        ref = self.operator.plan["roles"][actor]
        return bytes.fromhex(self.operator.keys["keys"][ref])

    def credential(self, actor):
        value = self.key(actor)
        generation = self.row["generation"]
        if generation == 1:
            return value
        return hmac.digest(self.key("master"), b"rotate/"+generation.to_bytes(8, "big")+value,
                           "sha256")

    def call(self, actor, op, **fields):
        live = op != "status" and self.current()

        def sign(role, value):
            if value.startswith(b"current/") and not live:
                return ""
            return hmac.digest(self.credential(role), value, "sha256").hex()

        frame = self.envelope(self.row, {"op": op, **fields}, actor, sign)
        self.hub.stdin.write(seal.encode(frame)+b"\n")
        self.hub.stdin.flush()
        self.row = target.read(self.hub)
        return self.row

    def ok(self, actor, op, **fields):
        result = self.call(actor, op, **fields)
        check(result["result"] == "ok", "denied "+op)
        return result

    def request(self, action, **data):
        if action == "admit":
            return self.call("source", action, **data)["result"]
        if action == "assign":
            identity = data["task"]["event"]["delivery_id"]
            lease = self.ok("worker", "acquire", delivery=identity)["lease"]
            self.ok("worker", "dispatch", lease=lease)
            return lease
        if action == "status":
            return self.ok("auditor", "status")
        if action == "effect":
            return self.ok("destination", action, **data)
        if action == "settle":
            # Called only after the native practice confirmed the exact commitment.
            return self.ok("destination", data["method"], lease=data["lease"],
                           proof=receipt(data["task"]))["receipts"]
        raise ValueError("unsupported rehearsal")

    def other_ledgers(self):
        return [self.relay.handle(index, "ledger") for index in (1, 2)]


def dependencies():
    observed = {"image": sites.IMAGE.removeprefix("sha256:"), "upstreams": LOCK,
                "chart": ["0.1.0", sites.PACKAGES["chart"]],
                "practice": ["0.1.0", sites.PACKAGES["practice"]]}
    check(all(seal.INPUTS[k] == v for k, v in observed.items()), "peer input")
    check(seal.CONTRACTS == {"facts_pin": sites.FACTS, "link_pin": sites.LINK,
                             "mapping_pin": sites.MAPPING}, "contract")
    return seal.INPUTS


@contextmanager
def peers_with_readers():
    active = {}
    try:
        with sites.pool() as active:
            yield active
    finally:
        for client in active.values():
            if client is not None and client.stdout is not None:
                client.stdout.close()


def verify_adapters(files):
    body = files["adapters/channel.py"]
    check((HERE/"adapters/channel.py").read_bytes() == body, "channel mismatch")
    observer = sites.upload("observer.py")["observer.py"]
    check(b64decode(observer, validate=True) == files["adapters/observer.py"], "observer mismatch")
    with os.fdopen(os.memfd_create("channel"), "w+b") as stream:
        with ZipFile(stream, "w") as library:
            library.writestr("channel.py", body)
        stream.flush()
        loader = zipimporter(f"/proc/self/fd/{stream.fileno()}")
        spec = loader.find_spec("channel")
        module = module_from_spec(spec)
        loader.exec_module(module)
        return module.envelope


def acceptance(bundle, packages, exercise):
    data, trust, bootstrap = bundle
    _, files = seal.verify(data, **trust)
    frame = verify_adapters(files)
    with peers_with_readers() as active:
        peers, bindings = sites.install(active, "ohh-012-"+uuid4().hex, packages, supervise=True,
                                        observer=files["adapters/observer.py"])
        with target.private(data, trust, bootstrap, dependencies()) as machine:
            machine.provision(bindings[0])
            path = Live(peers, bindings[0], machine, frame)
            try:
                result = exercise(machine, path)
                record = result if "manifest" in result else machine.identities()
            finally:
                path.stop()
    check(all(proc.returncode == 0 for proc in active.values()), "peer cleanup")
    record["removed"] = True
    print("One isolated verified release, committed outcome, unaffected peers and removal", flush=True)
    return record


def prepare():
    code = build_release.revision()
    data, trust = build_release.release(code)
    bootstrap = build_release.read(code, "distribution/seal.py")
    print("Compared two complete builds", code, trust["digest"], flush=True)
    return data, trust, bootstrap


def run(root, exercise):
    packages = sites.inputs(root)
    bundle = prepare()
    return [acceptance(bundle, packages, exercise) for _ in range(2)]
