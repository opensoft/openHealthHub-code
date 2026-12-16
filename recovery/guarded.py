"""Installed site supervisor for the synthetic process-stop rehearsal."""
from base64 import b64encode
import json
import os
from pathlib import Path
import signal
import socket
import sys
import time
from uuid import uuid4

import frappe
from committed import Transactions, reading, snapshot
from fixture import check, reply
from schedule import remaining
from siteio import packet


def unacknowledged(tx, visit, boundary):
    check(tx.peer.role == "chart" and boundary in ("before", "after"))
    encounter = tx.encounters[visit]
    frappe.set_user(tx.peer.actor)
    mid = tx.peer.module("ehr_site").sign(encounter, str(uuid4()), snapshot(encounter))
    check(frappe.db.sql("SELECT message_id FROM ehr_outbox WHERE message_id=%s", (mid,)) == ((mid,),))
    if boundary == "after":
        frappe.db.commit()
    return {"boundary": boundary}


def position(tx, event):
    # Follow the committed Encounter lineage. Outbox seq is site-wide,
    # whereas delivery order is scoped to this encounter.
    change = event["change"]
    point, = [p for p in change["targets"] if p["kind"] == "Encounter"]
    encounter, = [value for value in tx.encounters
                  if tx.ref("Encounter", value) == event["encounter_ref"] == point["ref"]]
    digest = tx.fingerprint
    key = digest(("Encounter", encounter, point["version"]))
    fields = (tx.channel.scope, digest(encounter), digest(("Encounter", encounter)))
    with reading() as sql:
        rows = sql("SELECT ref,previous FROM ehr_fact_history "
                   "WHERE scope=%s AND encounter=%s AND resource=%s", fields)
    chain = dict(rows)
    check(len(chain) == len(rows))
    sequence = int(change["type"] == "withdrawal")
    while key:
        key = chain.pop(key)
        sequence += 1
    return sequence


def sweep(tx):
    check(tx.peer.role == "chart")
    with reading() as sql:
        rows = sql("SELECT message_id FROM ehr_outbox WHERE pair=%s "
                   "AND envelope IS NOT NULL ORDER BY seq",
                   (tx.peer.gate.pair_id(tx.peer.cfg),))
    events = [tx.source(mid) for mid, in rows]
    return [{"event": event, "sequence": position(tx, event)} for event in events]


def interrupt_receiver(tx, frame, boundary):
    check(tx.peer.role == "practice" and boundary in ("before", "after", "ordinary"))
    frappe.set_user(tx.peer.user)
    answer = tx.peer.module("ehr_site").receive(**frame)
    if boundary == "before":
        return {"boundary": "before"}
    deadline = tx.commit_permit()
    if type(deadline) is not int or time.clock_gettime_ns(time.CLOCK_BOOTTIME)//1_000_000 >= deadline:
        frappe.db.rollback()
        return "refused"
    frappe.db.commit()
    if boundary == "after":
        return {"boundary": "after"}
    tx.endpoint.packet = frame
    tx.endpoint.answer = answer
    return "committed"


def recover_answer(tx, event, frame):
    # The transient response was destroyed with the practice process.
    # A read-only lookup must prove the exact original accepted outcome
    # before the practice's own channel may encode that same receipt.
    check(tx.peer.role == "practice" and tx.peer.authority(event))
    msg = tx.channel.unpack("notify", packet(frame))
    check(all(event[k] == v for k, v in tx.project(msg).items()))
    mid = event["message_id"]
    issuer = tx.fingerprint([tx.channel.tenant, tx.channel.chart])
    bound = (issuer, mid, tx.peer.gate.binding(tx.channel, msg))
    with reading() as sql:
        row, = sql("SELECT outcome FROM ehr_receipts WHERE issuer=%s AND event=%s", bound[:2])
        outcome = json.loads(row[0])
        check(tx.receipt(sql, bound, outcome, event["change"], False))
        encoded = tx.channel.pack("receipt/"+mid, outcome)
    tx.endpoint.packet = frame
    tx.endpoint.answer = b64encode(encoded).decode("ascii")
    return "recovered"


def verify_receipt(tx, event):
    change = event["change"]
    if change["type"] != "withdrawal":
        return tx.confirm(event)
    # This workload exercises a current bilateral grant. Historical
    # authorization is a separate path in the installed 010 suite.
    check(tx.peer.authority(event))
    msg = tx.channel.unpack("notify", packet(tx.endpoint.packet))
    check(all(event[k] == v for k, v in tx.project(msg).items()))
    mid = event["message_id"]
    key = tx.fingerprint([tx.channel.tenant, tx.channel.chart])
    bound = (key, mid, tx.peer.gate.binding(tx.channel, msg))
    from base64 import b64decode
    receipt = tx.channel.unpack("receipt/"+mid, b64decode(tx.endpoint.answer, validate=True))
    with reading() as sql:
        check(tx.receipt(sql, bound, receipt, change, False))
    return receipt["action"]


def absent(tx, event):
    peer = tx.peer
    check(peer.role == "practice" and peer.authority(event))
    issuer = tx.fingerprint([tx.channel.tenant, tx.channel.chart])
    bound = (issuer, event["message_id"])
    with reading() as sql:
        check(not sql("SELECT 1 FROM ehr_staged WHERE pair=%s", (peer.gate.pair_id(peer.cfg),)))
        check(not sql("SELECT 1 FROM ehr_pending_deliveries WHERE issuer=%s AND event=%s", bound))
        check(not sql("SELECT 1 FROM ehr_expired_corrections WHERE issuer=%s AND event=%s", bound))
        return not sql("SELECT 1 FROM ehr_receipts WHERE issuer=%s AND event=%s", bound)


def wait_time(tx, mid, attempt):
    check(tx.peer.role == "chart")
    with reading() as sql:
        rows = sql("SELECT message_id, attempts, status, last_code, next_due FROM ehr_outbox "
                   "WHERE pair=%s AND message_id=%s",
                   (tx.peer.gate.pair_id(tx.peer.cfg), mid))
        return remaining(mid, rows, int(time.time()), attempt=attempt)


def retry_dispatch(tx, mid, attempt):
    peer = tx.peer
    frappe.init(site=peer.site)
    try:
        frappe.connect()
        with reading() as sql:
            rows = sql("SELECT message_id, attempts, status, last_code FROM ehr_outbox "
                       "WHERE pair=%s AND status IN ('ready','sending') AND next_due<=%s "
                       "ORDER BY seq LIMIT 1", (peer.gate.pair_id(peer.cfg), int(time.time())))
            check(attempt in (1, 2) and rows == ((mid, attempt, "ready", "retry"),))
        return peer.module("ehr_site").dispatch(limit=1)
    finally:
        frappe.destroy()


def next_due(tx):
    # Include the chart adapter's ten-second lookahead plus a bounded
    # scheduling margin. Nothing is released before the actual due time.
    now = int(time.time())
    with reading() as sql:
        head = sql("SELECT message_id,attempts,status,next_due FROM ehr_outbox "
                   "WHERE pair=%s AND status IN ('ready','sending') AND next_due<=%s "
                   "ORDER BY seq LIMIT 1", (tx.peer.gate.pair_id(tx.peer.cfg), now+12))
    row, = head
    check(row[2] == "ready" and type(row[3]) is int)
    return row[0], row[1], max(0, row[3]-now)


def reject_local(tx, job, mid, attempt):
    # Use only the chart's own scheduler. Its local adapter refuses
    # this held head without forwarding a packet to either sender.
    check(tx.in_flight is None and job["event"]["message_id"] == mid)
    if attempt == 0:
        tx.endpoint.start(lambda: tx.endpoint.schedule(mid))
    else:
        tx.endpoint.start(lambda: retry_dispatch(tx, mid, attempt))
    tx.in_flight = tx.source(mid)
    check(all(job["event"][key] == value for key, value in tx.in_flight.items()))
    check(tx.finish(None) == 0)


def wait_for_held(tx, mid, attempt, wait, deadline):
    while wait:
        check(time.monotonic()+wait < deadline)
        time.sleep(wait)
        observed, count, wait = next_due(tx)
        check((observed, count) == (mid, attempt))
    check(time.monotonic() < deadline)


def ready_after_holds(tx, held, target):
    check(tx.peer.role == "chart")
    pending = {job["event"]["message_id"]: job for job in held}
    check(target not in pending and len(pending) == len(held))
    deadline = time.monotonic()+15
    for _ in range(len(pending)+1):
        mid, attempt, wait = next_due(tx)
        if mid == target:
            return wait == 0
        check(mid in pending)
        wait_for_held(tx, mid, attempt, wait, deadline)
        # Native dispatch independently checks eligibility again.
        reject_local(tx, pending.pop(mid), mid, attempt)
    return False


def check_holds(tx, held):
    for job in held:
        event = job["event"]
        if tx.peer.role == "chart":
            source = tx.source(event["message_id"])
            check(all(event[key] == value for key, value in source.items()))
            check(position(tx, event) == job["sequence"])
        else:
            check(absent(tx, event))


def observation(tx, tasks, held):
    from uuid import UUID
    rows = {}
    combined = tasks + held
    check(combined and all(tx.peer.authority(item["event"]) for item in combined))
    check(len({job["event"]["message_id"] for job in combined}) == len(combined))
    check_holds(tx, held)
    with reading() as sql:
        if tx.peer.role == "chart":
            results = sql("SELECT source_event,message_id,binding,status,envelope FROM ehr_outbox "
                          "WHERE pair=%s AND scope=%s",
                          (tx.peer.gate.pair_id(tx.peer.cfg), tx.channel.scope))
            check(len(results) == len(combined))
            waiting = {r[1] for r in results if r[3] == "ready" and r[4] is not None}
            check(waiting == {job["event"]["message_id"] for job in held})
            for job in tasks:
                event = job["event"]
                mid = event["message_id"]
                check(tx.ref("delivery", mid) == event["delivery_id"])
                found, = [r for r in results if r[0] == event["source_event_id"] and r[1] == mid]
                check(found[3:] == ("accepted", None))
                rows[mid] = found[2]
            used = sql("SELECT nonce FROM ehr_read_requests WHERE scope=%s", (tx.channel.scope,))
            return {"receipts": rows, "reads": [str(UUID(hex=row[0])) for row in used]}
        issuer = tx.fingerprint([tx.channel.tenant, tx.channel.chart])
        records = sql("SELECT event,content,outcome FROM ehr_receipts WHERE issuer=%s", (issuer,))
        check(len(records) == len(tasks))
        for task in tasks:
            event = task["event"]
            mid = event["message_id"]
            entry, = [row for row in records if row[0] == mid]
            check(tx.ref("delivery", mid) == event["delivery_id"])
            bound = (issuer, mid, entry[1])
            check(tx.receipt(sql, bound, json.loads(entry[2]), event["change"], False))
            rows[mid] = entry[1]
        return rows


def interrupt_change(tx, visit, kind):
    if kind == "correction":
        result = tx.sign(visit, correction=True)
    else:
        check(kind == "withdrawal")
        result = tx.withdraw(visit, permitted=True)
    check(result["change"]["type"] == kind)
    return {"boundary": "after"}


def handle(peer, data):
    action = data.pop("action")
    tx = peer.transactions
    if action == "ready_after_holds":
        return ready_after_holds(tx, **data)
    if action == "crash_receive":
        check(peer.role == "practice" and peer.authority(data["event"]))
        msg = tx.channel.unpack("notify", packet(data["frame"]))
        check(all(data["event"][k] == v for k, v in tx.project(msg).items()))
        return interrupt_receiver(tx, data["frame"], data["boundary"])
    if action == "reopen":
        return recover_answer(tx, **data)
    if action == "confirm":
        return verify_receipt(tx, data["event"])
    if action == "crash_change":
        return interrupt_change(tx, data["visit"], data["kind"])
    if action == "absent":
        return absent(tx, **data)
    if action == "observe":
        return observation(tx, **data)
    if action == "due":
        return wait_time(tx, **data)
    if action == "retry":
        mid = data["mid"]
        check(peer.role == "chart" and tx.in_flight is None)
        frame = tx.endpoint.start(lambda: retry_dispatch(tx, mid, data["attempt"]))
        tx.in_flight = tx.source(mid)
        return frame
    if action == "crash_sign":
        return unacknowledged(peer.transactions, **data)
    if action == "sweep":
        return sweep(peer.transactions)
    return peer.handle(action, data)


def response(stream, payload):
    stream.write(json.dumps(payload).encode()+b"\n")
    stream.flush()


def receive(stream):
    frame = stream.readline(4_194_304)
    check(frame.endswith(b"\n"))
    return json.loads(frame)


def application(peer, stream):
    try:
        frappe.init(site=peer.site)
        frappe.connect()
        def ask():
            response(stream, {"vote": "effect"})
            return receive(stream)
        peer.transactions = Transactions(peer)
        peer.transactions.commit_permit = ask
        response(stream, "ready")
        while True:
            result = handle(peer, receive(stream))
            response(stream, result)
            if isinstance(result, dict) and "boundary" in result:
                signal.pause()
    except Exception as error:
        trace = error.__traceback__
        position = 0
        while trace:
            if Path(trace.tb_frame.f_code.co_filename).name == "guarded.py":
                position = trace.tb_lineno
            trace = trace.tb_next
        response(stream, {"file": "site", "fault": position})


class SiteProcess:
    def __init__(self, peer):
        self.peer = peer
        self.pid = None
        self.stream = None

    def start(self):
        parent, child = socket.socketpair()
        with parent, child:
            parent.settimeout(22)
            self.pid = os.fork()
            if self.pid == 0:
                try:
                    parent.close()
                    application(self.peer, child.makefile("rwb"))
                finally:
                    os._exit(1)
            child.close()
            self.stream = parent.makefile("rwb")
            check(receive(self.stream) == "ready")

    def stop(self):
        if self.pid:
            os.kill(self.pid, signal.SIGKILL)
            pid, status = os.waitpid(self.pid, 0)
            check(pid == self.pid and os.waitstatus_to_exitcode(status) == -signal.SIGKILL)
            self.pid = None
            self.stream.close()

    def call(self, command):
        response(self.stream, command)
        result = receive(self.stream)
        if result == {"vote": "effect"}:
            reply(result)
            response(self.stream, json.loads(sys.stdin.readline(128)))
            result = receive(self.stream)
        if isinstance(result, dict) and "fault" in result:
            return result
        if command["action"] == "crash_receive":
            if result in ("committed", "refused"):
                return result
            check(result == {"boundary": command["boundary"]})
            self.stop()
            self.start()
            if command["boundary"] == "before":
                return "stopped"
            return self.call({"action": "reopen", "frame": command["frame"],
                              "event": command["event"]})
        if command["action"] in ("crash_sign", "crash_change"):
            check(result == {"boundary": command["boundary"]})
            self.stop()
            self.start()
            return "restarted"
        return result


def supervise(peer):
    frappe.destroy()
    worker = SiteProcess(peer)
    try:
        worker.start()
        reply(True)
        for line in sys.stdin:
            reply(worker.call(json.loads(line)))
    finally:
        worker.stop()
