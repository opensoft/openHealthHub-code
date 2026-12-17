"""Reauthenticate the component generation on every private service request."""
import hmac
import json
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
            seal.emit(ready | {"result": "denied"})
            continue
        ready, changed = request(proc, line, expected, ready)
        restored = restored or changed
        seal.emit(ready)
    require(expected["witness"] == service.witness(), install.OCCUPIED)
    if restored:
        return service.changed_relations(initial, service.relations(), True)
    return service.overflow_map()


def start(control, files, reports, activated=None):
    require(control.owner.inspect(files, "start") == install.INSTALLED, install.OCCUPIED)
    marker = install.regular(HOME/install.RECORD)
    layout = install.database_layout()
    expected = install.private_store()
    with service.database(HOME, False), service.service(HOME, control.selection, False) as (proc, ready):
        require(executable(proc) == reports["service"], SCOPE)
        if activated:
            require(ready["path"] == "paused", SCOPE)
            activated()
        observed = serve(control, proc, ready, expected, reports["generation"])
    install.confirm_layout(layout, observed)
    require(marker == install.regular(HOME/install.RECORD), install.OCCUPIED)
    install.intact(files)
    install.owned(HOME, {install.RECORD, install.RELEASE, *install.RESOURCE})
    require(install.private_store() == expected, install.OCCUPIED)
    control.owner.publish(install.INSTALLED)
