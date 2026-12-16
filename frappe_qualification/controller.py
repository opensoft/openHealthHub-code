"""Independent loopback fixture. Only this process can exercise participant keys."""
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import subprocess as sp
import sys
import time
from threading import Thread
import unittest
from unittest.mock import patch

from pilot import Pilot
from test_exchange import Boundary, EVENT, STATUS
from scenarios import Browser, Installed


def emit(value):
    print(json.dumps(value), flush=True)


class Bridge(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        ctrl = self.server.controller
        length = int(self.headers.get("Content-Length", "0"))
        capability = self.headers.get("Authorization")
        if capability not in ctrl.channels or not 0 < length <= 2048:
            self.send_error(403)
            return
        pilot, role, user = ctrl.channels[capability]
        msg = json.loads(self.rfile.read(length))
        body = msg["body"]
        scope = pilot.adapter.binding
        if (self.path not in ("/management/v1/control", "/management/v1/retry")
                or user != msg["user"] or any(body[k] != scope[k] for k in ("tenant_id", "route_id"))):
            self.send_error(403)
            return
        ctrl.forwarded += 1
        result = pilot.api(role, self.path, body)
        fault, ctrl.fault = ctrl.fault, None
        if fault == "delay":
            time.sleep(5)
            return
        if fault == "lost":
            return
        data = json.dumps([200, {"unsafe": True}] if fault == "invalid" else result).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


class Controller:
    def __init__(self):
        self.stack = ExitStack()
        self.channels = {}
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Bridge)
        self.server.controller = self
        Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.stack.close()

    def site(self, action, **data):
        emit(dict(action=action, **data))
        reply = json.loads(sys.stdin.readline())
        if action == "reset":
            self.credentials = reply
        elif reply != "ok":
            raise RuntimeError("fixture")

    def reset(self, login=True):
        self.channels = {}
        self.stack.close()
        self.fault = None
        self.forwarded = 0
        self.p, other = Pilot(Boundary()), Pilot(Boundary())
        for p in (self.p, other):
            p.autopublish = False
            self.stack.enter_context(p)
        users = {}
        for i, role in enumerate(("editor", "approver", "operator", "auditor", "editor")):
            pilot = other if i == 4 else self.p
            key = secrets.token_hex(32)
            account = f"user{i}@example.invalid"
            self.channels[key] = pilot, role, account
            users[account] = dict(user=account, role=role, key=key, port=self.server.server_port,
                                tenant_id=pilot.adapter.binding["tenant_id"],
                                route_id=pilot.adapter.binding["route_id"])
        self.site("reset", users=users)
        if not login:
            return self.p, other, []
        return self.p, other, [Browser(user, self.credentials[user]) for user in users]

    def queued(self, pilot=None):
        pilot = pilot or self.p
        b = pilot.adapter
        event = b.event()
        original = b.call
        grants = []

        def verify(**args):
            if args["op"] == "grant":
                grants.append(1)
                if len(grants) == 3:
                    return False
            return original(**args)

        with patch.object(b, "call", verify):
            if pilot.api("publisher", EVENT, event)[0] != 404:
                raise RuntimeError("queue")
        if pilot.api("publisher", STATUS + event["delivery_id"])[1]["state"] != "queued":
            raise RuntimeError("queue")
        return event


def main(cases=Installed):
    sp.run(["python3", "-I", "/retention.py"], stdout=sp.DEVNULL, check=True)
    os.mkdir("/tmp/socket", 0o700)
    sp.run(["initdb", "-D", "/tmp/data", "--auth-local=peer", "--auth-host=reject",
            "--no-locale", "-E", "UTF8"], stdout=sp.DEVNULL, check=True)
    sp.run(["pg_ctl", "-D", "/tmp/data", "-o",
            "-k /tmp/socket -h '' -c log_min_messages=fatal -c log_min_error_statement=panic -c shared_buffers=16MB",
            "-w", "start"], stdout=sp.DEVNULL, check=True)
    emit("ready")
    if json.loads(sys.stdin.readline()) != "installed":
        return

    class Results(unittest.TestResult):
        def addSuccess(self, test):
            self.passed.append(test._testMethodName)
            super().addSuccess(test)

        def stopTest(self, test):
            super().stopTest(test)
            errors = [s for t, s in self.failures + self.errors if t == test]
            emit({"case": test._testMethodName, "ok": test._testMethodName in self.passed,
                  "where": errors[0] if errors else ""})
            if json.loads(sys.stdin.readline()) != "received":
                raise RuntimeError("case receipt")

        def _exc_info_to_string(self, err, test):
            frames = []
            tb = err[2]
            while tb:
                fn = Path(tb.tb_frame.f_code.co_filename)
                if fn.parent == Path("/tmp/source"):
                    frames.append(fn.name + "@" + str(tb.tb_lineno))
                tb = tb.tb_next
            return " ".join([test.id(), err[0].__name__, *frames])

    cases.controller = Controller()
    try:
        result = Results()
        result.passed = []
        names = unittest.defaultTestLoader.getTestCaseNames(cases)
        names.sort(key=lambda name: (name == "test_exhausted", name != "test_expiry", name))
        unittest.TestSuite(cases(name) for name in names).run(result)
        emit({"results": {"count": result.testsRun, "passed": result.passed,
                          "failed": [s for _, s in result.errors + result.failures + result.skipped]}})
    finally:
        cases.controller.close()


if __name__ == "__main__":
    main()
