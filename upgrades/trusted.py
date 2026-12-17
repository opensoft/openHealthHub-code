"""Trusted offline entry. Accept input only from the private operator."""
from contextlib import contextmanager
import hmac
import json
import os
import subprocess
import sys
from zipfile import ZipFile

import release_pair
import seal
from seal import require

ORIGINAL = frozenset({"configuration.py", "install.py", "service.py"})
UPGRADE = frozenset({"coordinator.py", "compatibility.py", "migration.py", "progress.py", "rollback.py", "session.py"})
ACTIONS = ("plan", "advance", "probe", "health", "start", "compatible", "coordinated", "earlier")
KEYS = {"action", "base", "change", "sizes", "plan", "reports", "decision", "expected"}
BAD = "protocol"


def receive(stream):
    line = stream.readline(16384)
    try:
        header = json.loads(line)
    except (ValueError, RecursionError) as exc:
        raise seal.Refusal(BAD) from exc
    require(isinstance(header, dict) and header.keys() == KEYS and
            line == seal.encode(header)+b"\n" and header["action"] in ACTIONS, BAD)
    sizes = header["sizes"]
    require(isinstance(sizes, list) and len(sizes) == 4, BAD)
    result = [header]
    for size, limit in zip(sizes, (seal.LIMIT, seal.LIMIT, 16384, 16384)):
        require(type(size) is int and 0 < size <= limit, BAD)
        block = stream.read(size)
        require(len(block) == size, BAD)
        result.append(block)
    return result


@contextmanager
def modules(files, delta):
    with os.fdopen(os.memfd_create("upgrade-operator"), "w+b") as stream:
        with ZipFile(stream, "w") as package:
            for names, source in ((ORIGINAL, files), (UPGRADE, delta)):
                for name in sorted(names):
                    package.writestr(name, source[name])
        stream.flush()
        sys.path.insert(0, f"/proc/self/fd/{stream.fileno()}")
        try:
            yield
        finally:
            sys.path.pop(0)


def execute(header, control):
    import rollback
    action = header["action"]
    reports = header["reports"]
    if action == "start":
        control.start(reports)
    elif action == "probe":
        control.probe(reports, header["decision"])
    elif action == "health":
        seal.emit(control.health(reports))
    elif action == "earlier":
        rollback.start(control, reports)
    elif action in ("compatible", "coordinated"):
        decision = header["decision"]
        require(decision.keys() == {"votes", "observations"}, BAD)
        seal.emit(rollback.reverse(control, reports, decision["observations"], decision["votes"], action))
    else:
        seal.emit(control.drive(action, reports, header["expected"]))


def authorized(data, proof, plan, approval):
    release_pair.validate_approval(approval)
    require(approval == plan["approval"] == release_pair.approval(proof), "identity")
    return release_pair.verify(data, proof)


def operate(stream, approval=None):
    header, prior, data, config, store = receive(stream)
    _, files = release_pair.original(prior, header["base"])
    meta, delta = authorized(data, header["change"], header["plan"], approval)
    with modules(files, delta):
        import configuration
        import coordinator
        import service
        target = service.isolation()
        selection = configuration.resolve(config, store, target, release_pair.PRIOR)
        service.prerequisites(header["reports"]["peers"])
        signer = bytes.fromhex(header["base"]["signer"])
        legacy = hmac.digest(selection.owner, signer, "sha256")
        entry = coordinator.Transition(header["plan"], meta, delta, files, selection, legacy)
        require(entry.target == target, BAD)
        with coordinator.exclusive():
            require(not os.path.lexists(service.SOCKET.parent), BAD)
            execute(header, entry)


CATEGORIES = frozenset(("configuration", "participant", "adapters", "generation", "recovery",
                        "scope", "progress", "busy", "reconcile", "peers", "database",
                        "prerequisite", "contracts", "service", "administration", "evidence",
                        "ownership", "manifest", "release", "identity", "digest", "ledger"))


def category(error):
    if isinstance(error, seal.Refusal) and str(error) in CATEGORIES:
        return str(error)
    return "hold"


def main(approval):
    os.umask(0o077)
    try:
        operate(sys.stdin.buffer, approval)
    except (LookupError, OSError, ValueError, TypeError, RuntimeError, AttributeError,
            subprocess.SubprocessError) as error:
        seal.emit({"error": category(error)})
        raise SystemExit(1) from None
