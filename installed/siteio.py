"""Installed application HTTP and single-use loopback rendezvous for the native worker."""
import base64
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import queue
import secrets
import threading
import time

from observer import first_attempt

import frappe
import frappe.app
import requests
from werkzeug.serving import make_server, WSGIRequestHandler

from fixture import check


class Silent(WSGIRequestHandler):
    def log(self, *args):
        # Suppress request data in the synthetic application server.
        pass


class Origin(BaseHTTPRequestHandler):
    def log_message(self, *args):
        # The loopback relay exports no addresses or request paths.
        pass

    def do_POST(self):
        self.connection.settimeout(13)
        channel = self.server.channel
        cfg = channel.peer.cfg
        try:
            size = int(self.headers.get("Content-Length", "-1"))
            check(0 < size <= 65536 and self.headers["Host"] == cfg["peer_site"])
            check(secrets.compare_digest(self.headers["Authorization"], "token "+cfg["peer_token"]))
            expected = ("open_practice.ehr_site.receive" if cfg["role"] == "chart"
                        else "open_chart.ehr_site.read")
            check(self.path == "/api/method/"+expected)
            frame = json.loads(self.rfile.read(size))
            check(set(frame) == {"uid", "version", "wire"} and frame["version"] == "2.0")
            check(frame["uid"] == channel.peer.uid)
            reply = queue.Queue(1)
            channel.route.put_nowait((frame, reply))
            value = reply.get(timeout=11)
            check(value)
        except Exception:
            self.send_error(503)
            return
        data = json.dumps({"message": value}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


class Endpoint:
    def __init__(self, peer):
        self.peer = peer
        self.route = queue.Queue(1)
        self.work = ThreadPoolExecutor(max_workers=1)
        self.future = self.reply = None
        self.packet = self.answer = None
        frappe.app._site = peer.site
        web = make_server("127.0.0.1", 17900, frappe.app.application, threaded=True,
                          request_handler=Silent)
        origin = HTTPServer(("127.0.0.1", 17813), Origin)
        origin.channel = self
        for server in (web, origin):
            threading.Thread(target=server.serve_forever, daemon=True).start()

    def post(self, method, fields, *, integration=False, denied=False):
        peer = self.peer
        headers = {"Host": peer.site, "Accept": "application/json",
                   "Authorization": "token "+(peer.integration if integration else peer.operator)}
        module = ".ehr_links." if method == "revoke" else ".ehr_site."
        url = "http://127.0.0.1:17900/api/method/"+peer.app+module+method
        with requests.Session() as client:
            client.trust_env = False
            response = client.post(url, headers=headers, json=fields, timeout=(2, 16),
                                   allow_redirects=False)
        if denied:
            check(response.status_code >= 400 and response.json().get("exc_type") == "Refused")
            return None
        if method == "review" and response.status_code >= 400:
            check(response.json().get("exc_type") == "Refused")
            return None
        check(response.status_code == 200)
        return response.json()["message"]

    def schedule(self, mid):
        frappe.init(site=self.peer.site)
        try:
            frappe.connect()
            now = int(time.time())
            rows = frappe.db.sql("""SELECT message_id,status,attempts,next_due
                FROM ehr_outbox WHERE pair=%s AND status IN ('ready','sending')
                AND next_due<=%s ORDER BY seq LIMIT 1""",
                (self.peer.gate.pair_id(self.peer.cfg), now + 10))
            check(first_attempt(mid, rows, now))
            frappe.db.rollback()
            return self.peer.module("ehr_site").dispatch(limit=1)
        finally:
            frappe.destroy()

    def start(self, worker):
        check(self.future is None and self.route.empty())
        self.future = self.work.submit(worker)
        try:
            self.packet, self.reply = self.route.get(timeout=5)
        except queue.Empty:
            if self.future.done():
                self.future.result()
            raise
        return self.packet

    def finish(self, answer):
        check(self.future is not None and self.reply is not None)
        try:
            self.reply.put_nowait(answer)
            return self.future.result(timeout=6)
        finally:
            self.future = self.reply = self.packet = None

    def receive(self, frame):
        check(self.peer.role == "practice" and self.answer is None)
        self.packet = frame
        self.answer = self.post("receive", frame, integration=True)
        return True

    def resolve(self, accepted):
        try:
            if accepted:
                check(self.answer is not None)
                return self.answer
            return None
        finally:
            self.answer = self.packet = None


def packet(frame):
    return base64.b64decode(frame["wire"], validate=True)
