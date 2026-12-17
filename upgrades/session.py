"""Reauthenticate the component generation on every private service request."""
import hmac
import json
import subprocess
import sys
from pathlib import Path

import install
import seal
from seal import require
import service

SCOPE = "generation"
HOME = install.HOME


def wrap(frame, anchor, generation, secret):
    packet = {"frame": frame, "plan": anchor, "generation": generation}
    tag = hmac.digest(secret, b"exchange-session/v1\0"+seal.encode(packet), "sha256")
    return packet | {"tag": tag.hex()}


def unwrap(packet, anchor, generation, secret):
    require(isinstance(packet, dict) and "frame" in packet, SCOPE)
    expected = wrap(packet["frame"], anchor, generation, secret)
    require(hmac.compare_digest(seal.encode(packet), seal.encode(expected)), SCOPE)
    return packet["frame"]


def command(raw, control, generation):
    try:
        signed = json.loads(raw)
        boot = control.selection.boot
        frame = unwrap(signed, control.log.anchor, generation, bytes(boot["secret"]))
        return seal.encode(frame)+b"\n"
    except (ValueError, RecursionError, TypeError):
        return None


def executable(proc):
    # The kernel link is read only for this process under the private supervisor.
    return seal.digest_of(Path("/proc", str(proc.pid), "exe").read_bytes())


def request(proc, line, expected, previous):
    require(install.journal_inventory() == expected, install.OCCUPIED)
    proc.stdin.write(line)
    proc.stdin.flush()
    reply = service.read(proc)
    restored = service.track_copies(expected, line, reply)
    if reply["revision"] != previous["revision"]:
        expected["witness"] = service.witness()
    return reply, restored


def serve(control, proc, ready, expected, generation):
    initial = service.relations()
    restored = False
    seal.emit(ready)
    while raw := sys.stdin.buffer.readline(service.MAX_FRAME):
        require(raw.endswith(b"\n"), SCOPE)
        line = command(raw, control, generation)
        if line is None:
            seal.emit(ready | {"result": "denied", "lease": None, "delay": 0})
            continue
        ready, changed = request(proc, line, expected, ready)
        restored = restored or changed
        seal.emit(ready)
    require(expected["witness"] == service.witness(), install.OCCUPIED)
    if restored:
        return service.changed_relations(initial, service.relations(), True)
    return service.overflow_map()


def failed_probe(control, row):
    import migration
    import compatibility
    observed = migration.inspect(control.selection, control.delta[seal.BINARY], control.plan, False)
    compatibility.compare(observed, row)


def valid_service(ready, proc, reports):
    import coordinator
    require(ready.get("retired") is False and ready["expires"] > coordinator.now(), SCOPE)
    require(executable(proc) == reports["service"], SCOPE)



def launch(control, reports, expected, activated, client):
    import compatibility
    pending = activated is not None or client is not None
    try:
        with service.service(HOME, control.selection, False) as (proc, ready):
            valid_service(ready, proc, reports)
            if pending:
                require(ready["path"] == "paused", SCOPE)
            if client is not None:
                compatibility.compare(client, reports)
                raise seal.Refusal("service")
            pending = False
            if activated:
                activated()
            return serve(control, proc, ready, expected, reports["generation"]), None
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        if not pending:
            raise
        row = control.log.current()[1]["data"]["after"]
        failed_probe(control, row)
        return None, (row, error)


def start(control, files, reports, activated=None, *, client=None):
    require(control.owner.inspect(files, "start") == install.INSTALLED, install.OCCUPIED)
    marker = install.regular(HOME/install.RECORD)
    layout = install.database_layout()
    expected = install.private_store()
    with service.database(HOME, False):
        observed, failure = launch(control, reports, expected, activated, client)
    install.confirm_layout(layout, observed)
    require(marker == install.regular(HOME/install.RECORD), install.OCCUPIED)
    install.intact(files)
    install.owned(HOME, {install.RECORD, install.RELEASE, *install.RESOURCE})
    require(install.private_store() == expected, install.OCCUPIED)
    control.owner.publish(install.INSTALLED)
    if failure is not None:
        row, error = failure
        control.failure(row)
        raise error
