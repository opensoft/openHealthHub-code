"""Clean synthetic controller. Never transmit a cause or a service identity to the operator."""
from contextlib import contextmanager, redirect_stdout
import io
import json
import os
from pathlib import Path
import re
import secrets
import sys
from uuid import uuid4

HERE = Path(__file__).resolve().parent
CODE = HERE.parent
sys.path[:0] = [str(HERE), str(CODE/"distribution"), str(CODE/"upgrades")]
import broker
from intake import CleanupHeld
import procedures
import stations
from telemetry import encode, require

CAUSES = ("receipt", "authority", "service", "storage")
APPROVAL = {"digest": "438314fe1a577f0cac69aeb6477fa6221936284a029f9b22e95f12b3d609bda5",
            "signer": "f55b6db3c90cf2cd4ef0ab1796f93e5a06663718226d2efe9a5ce948a3e9de15"}


@contextmanager
def checked_resource(manager):
    resource = manager.__enter__()
    try:
        yield resource
    finally:
        try:
            manager.__exit__(*sys.exc_info())
        except Exception:
            raise CleanupHeld() from None


def releases():
    import drill
    import release_pair
    base, delta = [(Path(name+".tar").read_bytes(), json.loads(Path(name+".json").read_bytes()))
                   for name in ("base", "delta")]
    _, files = release_pair.original(*base)
    require(release_pair.approval(delta[1]) == APPROVAL)
    release_pair.verify(*delta)
    return (*base, files["seal.py"]), delta, drill.verify_adapters(files)


def operate(order, host, operator):
    while True:
        action = operator.read()
        order.accept(action)
        # Dispatch is possible only after an exact match in the fixed order.
        result = getattr(host, action)()
        if action == "dispose":
            return result
        operator.send(encode(result if action == "watch" else "verified"))


def outcome(run, host, order, diagnosis, observed):
    return host.alert | {"run": run, "cause": order.cause, "diagnosis": diagnosis,
                         "steps": order.completed, "native": observed, "routes": host.routes,
                         "generation": host.path.row["generation"], "reviewed": host.reviewed,
                         "disposal": "verified"}


@contextmanager
def stopping(path):
    try:
        yield
    finally:
        try:
            path.stop()
        except Exception:
            raise CleanupHeld() from None


def scenario(peers, binding, releases_in_use, cause, run):
    import drill
    import rehearsal
    import target
    prior, delta, frame = releases_in_use
    order = broker.Order(cause)
    with stations.station("operator_process") as operator:
        with checked_resource(target.private(*prior, drill.dependencies())) as machine:
            path = rehearsal.Work(peers, binding, machine, frame)
            host = broker.Broker(path, cause, delta, APPROVAL)
            with stopping(path):
                observed = operate(order, host, operator)
                identity = machine.identities()
        operator.send(encode("verified"))
        diagnosis = operator.read()
        order.finish(diagnosis)
    return identity, outcome(run, host, order, diagnosis, observed)


def group(packages, verified, causes, run):
    import drill
    import seal
    records, identities = [], []
    _, files = seal.verify(verified[0][0], **verified[0][1])
    with checked_resource(drill.peers_with_readers()) as active:
        sites, bindings = drill.sites.install(active, "ohh-014-"+uuid4().hex, packages,
                                             supervise=True, observer=files["adapters/observer.py"])
        for index, cause in enumerate(causes):
            peers = sites[2:4]+sites[:2]+sites[4:] if index else sites
            identity, evidence = scenario(peers, bindings[index], verified, cause, run)
            identities.append(identity)
            records.append(evidence)
        one, two = identities
        require(one["keys"].isdisjoint(two["keys"]))
        for key in ("target", "ledger", "witness", "peer", "scope"):
            require(one[key] != two[key])
    require(all(proc.returncode == 0 for proc in active.values()))
    return records


def rehearse(identity, peers):
    require(type(identity) is dict and identity.keys() ==
            {"source", "guide", "launcher", "digest", "manifest", "signer"})
    for name, value in identity.items():
        size = 40 if name == "source" else 64
        require(type(value) is str and len(value) == size and re.fullmatch("[0-9a-f]+", value))
    require(identity["guide"] == procedures.GUIDE)
    procedures.parse((HERE/"operator.md").read_bytes())
    import drill
    verified = releases()
    packages = drill.sites.inputs(Path(peers))
    causes = list(CAUSES)
    secrets.SystemRandom().shuffle(causes)
    run = secrets.token_hex(32)
    rows = [group(packages, verified, pair, run) for pair in (causes[:2], causes[2:])]
    return {"identity": identity, "run": run, "groups": rows, "disposal": "verified"}


if __name__ == "__main__":
    os.umask(0o077)
    try:
        with redirect_stdout(io.StringIO()):
            result = rehearse(json.load(sys.stdin), sys.argv[1])
    except CleanupHeld:
        print("cleanup")
        raise SystemExit(2) from None
    print(encode(result).decode())
