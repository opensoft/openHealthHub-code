"""Installed site supervisor for the synthetic process-stop rehearsal."""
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


def unacknowledged(tx, visit, boundary):
    check(tx.peer.role == "chart" and boundary in ("before", "after"))
    encounter = tx.encounters[visit]
    frappe.set_user(tx.peer.actor)
    mid = tx.peer.module("ehr_site").sign(encounter, str(uuid4()), snapshot(encounter))
    check(frappe.db.sql("SELECT message_id FROM ehr_outbox WHERE message_id=%s", (mid,)) == ((mid,),))
    if boundary == "after":
        frappe.db.commit()
    return {"boundary": boundary}


def sweep(tx):
    check(tx.peer.role == "chart")
    with reading() as sql:
        rows = sql("SELECT message_id FROM ehr_outbox WHERE pair=%s "
                   "AND envelope IS NOT NULL ORDER BY seq",
                   (tx.peer.gate.pair_id(tx.peer.cfg),))
    return [tx.source(mid) for mid, in rows]


def interrupt_receiver(tx, frame, boundary):
    check(tx.peer.role == "practice" and boundary in ("before", "after"))
    frappe.set_user(tx.peer.user)
    answer = tx.peer.module("ehr_site").receive(**frame)
    if boundary == "after":
        frappe.db.commit()
    # Keep the original authenticated packet local. Reopen against fresh
    # practice evidence before permitting any response to the source.
    return {"boundary": boundary, "answer": answer}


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


def wait_time(tx, mid):
    check(tx.peer.role == "chart")
    with reading() as sql:
        rows = sql("SELECT message_id, attempts, status, last_code, next_due FROM ehr_outbox "
                   "WHERE pair=%s AND status IN ('ready','sending') ORDER BY seq LIMIT 1",
                   (tx.peer.gate.pair_id(tx.peer.cfg),))
        return remaining(mid, rows, int(time.time()))


def retry_dispatch(tx, mid):
    peer = tx.peer
    frappe.init(site=peer.site)
    try:
        frappe.connect()
        with reading() as sql:
            rows = sql("SELECT message_id, attempts, status, last_code FROM ehr_outbox "
                       "WHERE pair=%s AND status IN ('ready','sending') AND next_due<=%s "
                       "ORDER BY seq LIMIT 1", (peer.gate.pair_id(peer.cfg), int(time.time())))
            check(rows == ((mid, 1, "ready", "retry"),))
        return peer.module("ehr_site").dispatch(limit=1)
    finally:
        frappe.destroy()


def observation(tx, tasks):
    from uuid import UUID
    rows = {}
    check(tasks and all(tx.peer.authority(item["event"]) for item in tasks))
    with reading() as sql:
        if tx.peer.role == "chart":
            results = sql("SELECT source_event,message_id,binding,status,envelope FROM ehr_outbox "
                          "WHERE pair=%s AND scope=%s",
                          (tx.peer.gate.pair_id(tx.peer.cfg), tx.channel.scope))
            check(len(results) == len(tasks))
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


def handle(peer, data):
    action = data.pop("action")
    tx = peer.transactions
    if action == "crash_receive":
        return interrupt_receiver(tx, data["frame"], data["boundary"])
    if action == "reopen":
        tx.endpoint.packet = data["frame"]
        tx.endpoint.answer = data["answer"]
        return tx.confirm(data["event"])
    if action == "absent":
        return absent(tx, **data)
    if action == "observe":
        return observation(tx, **data)
    if action == "due":
        return wait_time(tx, **data)
    if action == "retry":
        mid = data["mid"]
        check(peer.role == "chart" and tx.in_flight is None)
        frame = tx.endpoint.start(lambda: retry_dispatch(tx, mid))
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
    frame = stream.readline(65536)
    check(frame.endswith(b"\n"))
    return json.loads(frame)


def application(peer, stream):
    try:
        frappe.init(site=peer.site)
        frappe.connect()
        peer.transactions = Transactions(peer)
        response(stream, "ready")
        while True:
            result = handle(peer, receive(stream))
            response(stream, result)
            if isinstance(result, dict) and "boundary" in result:
                signal.pause()
    except BaseException as error:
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
        if isinstance(result, dict) and "fault" in result:
            return result
        if command["action"] == "crash_receive":
            check(result["boundary"] == command["boundary"])
            self.stop()
            self.start()
            if command["boundary"] == "before":
                return "stopped"
            return self.call({"action": "reopen", "answer": result["answer"],
                              "frame": command["frame"], "event": command["event"]})
        if command["action"] == "crash_sign":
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
