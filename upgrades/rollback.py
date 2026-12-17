"""Require complete, independent observations before either return path."""
import hmac
import json
import os
import sys

import compatibility
import coordinator
import install
import migration
import progress
import seal
from seal import require
import service

HOLD = "reconcile"
COORDINATED = "coordinated"
DIRECT = "compatible"
ROLES = ("operator", "source", "destination", "pause")
FIELDS = {"source", "practice", "requests", "receipts", "issued", "recovery", "configuration",
          "generation", "health", "target", "transition", "action", "plan"}


def attest(packet, boot):
    material = b"openHealthHub/return/v1\0"+seal.encode(packet)
    return {name: hmac.digest(bytes(boot["principals"][name]), material, "sha256").hex()
            for name in ROLES}


def approve(packet, votes, boot, now):
    require(isinstance(packet, dict) and packet.keys() == FIELDS, HOLD)
    expected = attest(packet, boot)
    require(hmac.compare_digest(seal.encode(votes), seal.encode(expected)), HOLD)
    for name in ("requests", "receipts", "issued", "recovery", "configuration", "generation"):
        require(type(packet[name]) is int and packet[name] >= 0, HOLD)
    require(0 <= now-packet["issued"] < 5000 and packet["health"] == "failed", HOLD)
    require(packet["source"] == packet["practice"] and
            any(seal.material(packet["source"], 32, HOLD)), HOLD)


def choose(plan, row, packet, votes, boot, now, action):
    approve(packet, votes, boot, now)
    require(packet["plan"] == seal.digest_of(seal.encode(plan)) and packet["action"] == action, HOLD)
    compatibility.recovery(plan["baseline"], now)
    require(packet["transition"] == plan["identity"] and packet["target"] == plan["to"]["target"]
            and packet["generation"] == plan["to"]["generation"], HOLD)
    coordinator.baseline_match(plan, row | {"migrated": False})
    require(row["migrated"] is True and row["revoked"] is False and
            row["held"] == row["queued"] == 0 and row["decisions"] < 60, HOLD)
    require(packet["requests"] == row["consumed"] and packet["receipts"] == row["jobs"] and
            row["uncertain"] == packet["receipts"]-row["receipts"] in (0, 1), HOLD)
    versions = (packet["recovery"], packet["configuration"])
    require(all(version in (1, 2) for version in versions), HOLD)
    required = COORDINATED if versions != (1, 1) or row["uncertain"] else DIRECT
    require(required == action, HOLD)
    return required


def retained(before, after):
    changes = {key: before[key]+1 for key in ("decisions", "revision", "generation")}
    compatibility.compare(after, before | changes)


def restore(selection, expected):
    # Only a separately signed operator frame may authorize the actual restore.
    with service.service(install.HOME, selection, False) as (proc, ready):
        require(ready["path"] == "paused" and not ready["retired"], HOLD)
        seal.emit(ready)
        line = sys.stdin.buffer.readline(8192)
        require(line.endswith(b"\n"), HOLD)
        payload = json.loads(json.loads(line)["payload"])
        require(payload["command"] == {"op": "restore"}, HOLD)
        require(install.journal_inventory() == expected, HOLD)
        proc.stdin.write(line)
        proc.stdin.flush()
        reply = service.read(proc)
        require(service.track_copies(expected, line, reply) and reply["path"] == "paused", HOLD)
        expected["witness"] = service.witness()
        seal.emit(reply)


def recover(control, before):
    home = install.HOME
    layout = install.database_layout()
    expected = install.private_store()
    with service.database(home, False):
        initial = service.relations()
        restore(control.selection, expected)
        changed = service.changed_relations(initial, service.relations(), True)
        report = migration.inspect(control.selection, control.delta[seal.BINARY], control.plan, False)
        retained(before, report)
    install.confirm_layout(layout, changed)
    require(install.private_store() == expected, HOLD)
    control.owner.publish(install.INSTALLED)
    return report


def reverse(control, reports, packet, votes, action):
    require(isinstance(packet, dict) and packet.keys() == FIELDS, HOLD)
    coordinator.readiness(control.plan, reports, coordinator.now())
    require(control.directory.is_dir() and not os.path.lexists(service.ROOT/"activated"), HOLD)
    progress_record = control.log.complete(control.measure)
    before = progress_record["after"]
    choose(control.plan, before, packet, votes, control.selection.boot, coordinator.now(), action)
    require(not os.path.lexists(service.ROOT/"return-intent"), HOLD)
    control.check(True)
    intent = seal.encode({"plan": control.log.anchor, "return": action,
                          "evidence": seal.digest_of(seal.encode(packet))})
    progress.persist(service.ROOT/"return-intent", hmac.digest(control.owner.key, intent, "sha256")+intent)
    result = recover(control, before) if action == COORDINATED else before
    migration.switch(install.HOME/install.RELEASE/seal.BINARY, control.files[seal.BINARY],
                     control.prior[seal.BINARY])
    require(control.owner.inspect(control.prior) == install.INSTALLED, HOLD)
    key = return_key(control)
    marker = install.regular(install.HOME/install.RECORD)
    progress.persist(install.HOME/install.PENDING, coordinator.rebind(control.owner, key, marker))
    install.Ownership.commit()
    require(install.Ownership(key).inspect(control.prior) == install.INSTALLED, HOLD)
    status = {"action": action, "generation": result["generation"], "paused": True}
    end(control, status)
    return status


def return_key(control):
    return hmac.digest(control.owner.key, b"earlier-owner/v1", "sha256")


def endorsement(control, body):
    intent = install.regular(service.ROOT/"return-intent")
    return hmac.digest(control.owner.key, b"returned/v1\0"+intent+b"\0"+body, "sha256")


def end(control, status):
    body = seal.encode(status)
    progress.persist(service.ROOT/"returned", endorsement(control, body)+body)


def completed(control):
    require(os.path.lexists(service.ROOT/"returned") and
            os.path.lexists(service.ROOT/"return-intent"), HOLD)
    raw = install.regular(service.ROOT/"returned")
    require(hmac.compare_digest(endorsement(control, raw[32:]), raw[:32]), HOLD)
    return json.loads(raw[32:])


def start(control, reports):
    status = completed(control)
    expected = control.plan["from"] | {"generation": control.plan["to"]["generation"]+1}
    compatibility.compare(reports, expected)
    compatibility.recovery(control.plan["baseline"], coordinator.now())
    require(status["paused"] is True, HOLD)
    control.owner = install.Ownership(return_key(control))
    install.dispatch("start", control.owner, control.selection, control.prior)
