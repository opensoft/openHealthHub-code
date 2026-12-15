"""Installed-client checks. All positive effects require a separate observer."""
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPConnection
from http.cookies import SimpleCookie
import json
import unittest
from uuid import uuid4

from test_administration import command, FIELDS
from test_exchange import EVENT, RECEIPT, STATUS, proof

RPC = "/api/method/"
CLIENT = RPC + "exchange_admin.api.submit"
CANARY = "synthetic-rejected-argument"


def http(path, body, headers, method="POST"):
    wire = body if isinstance(body, bytes) else json.dumps(body).encode()
    conn = HTTPConnection("127.0.0.1", 8080, timeout=12)
    try:
        conn.request(method, path, wire, {"Content-Type": "application/json", **headers})
        response = conn.getresponse()
        content = response.read(65537)
        if len(content) > 65536 or CANARY.encode() in content:
            raise AssertionError("response boundary")
        return response, content
    finally:
        conn.close()


class Browser:
    def __init__(self, user, password):
        reply, _ = http(RPC + "login", dict(usr=user, pwd=password), {})
        cookies = SimpleCookie()
        for raw in reply.headers.get_all("Set-Cookie", []):
            cookies.load(raw)
        if reply.status != 200 or "sid" not in cookies or cookies["sid"].value == "Guest":
            raise AssertionError("real login")
        self.headers = {"Cookie": "sid=" + cookies["sid"].value,
                        "X-Frappe-CSRF-Token": reply.getheader("X-Frappe-CSRF-Token", "")}

    def call(self, operation, **fields):
        reply, content = http(CLIENT, dict(operation=operation, **fields), self.headers)
        if reply.getheader("Cache-Control") != "no-store" or reply.getheader("Set-Cookie"):
            raise AssertionError("unsafe management response")
        if reply.status != 200:
            if content:
                raise AssertionError("denial leaked data")
            return None
        result = json.loads(content)
        if set(result) != {"message"}:
            raise AssertionError("unexpected response")
        return result["message"]


def approval(snapshot):
    return dict(revision=snapshot["revision"], digest=snapshot["digest"])


class Installed(unittest.TestCase):
    """Each case gets new independent Rust services and fresh login sessions."""

    def setUp(self):
        self.p, self.q, self.clients = self.controller.reset()
        self.editor, self.approver, self.operator, self.auditor, self.other = self.clients
        self.b = self.p.adapter

    def observe(self):
        status, result = command(self.p, "editor", "review")
        self.assertEqual(status, 200)
        return result

    def grant(self, role, previous):
        status, result = command(self.p, role, "grant", previous)
        self.assertEqual(status, 200)
        return result

    def active(self):
        draft = self.editor.call("draft", revision=0)
        both = self.grant("recipient", self.grant("publisher", draft))
        state = self.approver.call("publish", **approval(both))
        self.assertEqual(state, self.observe())
        self.assertEqual(state["state"], "active")
        return state

    def test_review(self):
        self.assertTrue(self.editor.headers["X-Frappe-CSRF-Token"])
        self.assertEqual(self.editor.call("review"), self.observe())
        self.assertEqual(self.controller.forwarded, 1)

    def test_ambiguous_and_unauthenticated(self):
        valid = self.editor.headers
        token = "X-Frappe-CSRF-Token"
        good = {"operation": "review"}
        for headers in ({}, {"Cookie": valid["Cookie"]}, {**valid, token: "wrong"},
                        {**valid, token: self.other.headers[token]},
                        {**valid, "Cookie": "sid=invalid"}, {**valid, "Authorization": "Bearer unknown"},
                        {**valid, "X-Frappe-Site-Name": "other.invalid"}):
            self.denied(good, headers)
        self.denied(good, valid, method="GET")
        self.denied(good, valid, query="?operation=draft")
        self.denied(b'{"operation":"draft","operation":"review"}', valid)
        self.denied(b'{', valid)
        for key in ("tenant_id", "role", "host", "user", "credential", "route_id",
                    "cmd", "sid", "ignore_permissions", "extra"):
            self.denied({**good, key: CANARY}, valid)
        self.assertEqual(self.controller.forwarded, 0)
        self.assertEqual(self.editor.call("review"), self.observe())

    def denied(self, body, headers, method="POST", query=""):
        response, content = http(CLIENT + query, body, headers, method)
        self.assertIn(response.status, (400, 401, 403, 404, 405))
        self.assertEqual(content, b"")
        self.assertEqual(response.getheader("Cache-Control"), "no-store")

    def test_logout(self):
        self.assertEqual(self.editor.call("review"), self.observe())
        self.assertEqual(http(RPC + "logout", {}, self.editor.headers)[0].status, 200)
        self.assertIsNone(self.editor.call("review"))
        self.assertEqual(self.controller.forwarded, 1)
        self.assertEqual(self.other.call("review"), command(self.q, "editor", "review")[1])

    def test_binding_loss(self):
        for fault in ("missing", "wrong_user", "wrong_tenant", "wrong_route", "wrong_run"):
            self.controller.site(fault)
            self.assertIsNone(self.editor.call("review"))
        self.assertEqual(self.controller.forwarded, 0)
        self.controller.site("restore")
        self.assertEqual(self.editor.call("review"), self.observe())

    def test_expiry(self):
        self.controller.site("expire")
        self.assertIsNone(self.editor.call("review"))
        self.assertEqual(self.controller.forwarded, 0)
        self.assertIsNotNone(self.other.call("review"))

    def test_disabled(self):
        self.controller.site("disable")
        self.assertIsNone(self.editor.call("review"))
        self.assertEqual(self.controller.forwarded, 0)
        self.assertIsNotNone(self.other.call("review"))

    def test_two_tenants(self):
        first = self.editor.call("draft", revision=0)
        second = command(self.q, "editor", "review")[1]
        self.assertNotEqual(first, second)
        self.assertEqual(first, self.observe())
        for client in (self.editor, self.other, self.editor, self.other):
            self.assertEqual(client.call("review"), first if client is self.editor else second)
        with ThreadPoolExecutor(max_workers=2) as pool:
            values = list(pool.map(lambda c: c.call("review"), [self.editor, self.other] * 3))
        self.assertEqual(values, [first, second] * 3)
        self.controller.fault = "lost"
        self.assertIsNone(self.editor.call("review"))
        self.assertEqual(self.other.call("review"), second)

    def test_approval(self):
        draft = self.editor.call("draft", revision=0)
        self.assertEqual(draft, self.observe())
        self.assertIsNone(self.approver.call("publish", **approval(draft)))
        both = self.grant("recipient", self.grant("publisher", draft))
        for role in (self.editor, self.operator, self.auditor):
            self.assertIsNone(role.call("publish", **approval(both)))
        for op in ("grant", "revoke", "read", "sign", "remap"):
            self.assertIsNone(self.approver.call(op, **approval(both)))
        self.assertIsNone(self.approver.call("publish", revision=both["revision"], digest="0"*64))
        self.assertIsNone(self.approver.call("publish", **approval(draft)))
        self.assertEqual(both, self.observe())
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda _: self.approver.call("publish", **approval(both)), range(2)))
        self.assertEqual(results.count(None), 1)
        self.assertIn(self.observe(), results)
        self.assertEqual(self.observe()["state"], "active")
        rows = command(self.p, "auditor", "audit")[1]
        self.assertEqual(sum(r["operation"] == "publish" and r["outcome"] == "allowed" for r in rows), 1)

    def test_revoked(self):
        current = self.active()
        revoked = command(self.p, "publisher", "revoke", current)[1]
        self.assertIsNone(self.approver.call("resume", **approval(revoked)))
        self.assertEqual(self.observe(), revoked)
        self.assertNotEqual(revoked["state"], "active")

    def test_outage(self):
        self.active()
        self.controller.site("stop")
        with self.assertRaises(OSError):
            self.operator.call("pause")
        paused = command(self.p, "operator", "pause")[1]
        self.assertEqual(paused["state"], "paused")
        self.assertEqual(self.p.api("publisher", EVENT, self.b.event("withdrawal"))[0], 404)
        self.controller.site("start")
        self.assertEqual(self.editor.call("review"), paused)
        self.assertIsNone(self.operator.call("resume", **approval(paused)))
        self.assertEqual(self.approver.call("resume", **approval(paused))["state"], "active")
        self.assertEqual(self.other.call("review")["state"], "disabled")

    def test_retry(self):
        self.active()
        event = self.controller.queued()
        key = event["delivery_id"]
        paused = self.operator.call("pause")
        self.assertEqual(paused, self.observe())
        self.assertIsNone(self.operator.call("retry", revision=paused["revision"], delivery_id=key))
        active = self.approver.call("resume", **approval(paused))
        rev = active["revision"]
        self.assertIsNone(self.operator.call("retry", revision=rev, delivery_id=str(uuid4())))
        self.assertEqual(self.b.dispatches, 0)
        self.assertEqual(self.operator.call("retry", revision=rev, delivery_id=key), {"outcome":"allowed"})
        self.assertIsNone(self.operator.call("retry", revision=rev, delivery_id=key))
        self.assertEqual(self.p.api("recipient", RECEIPT, proof(event))[0], 204)
        self.assertIsNone(self.operator.call("retry", revision=rev, delivery_id=key))
        self.assertEqual(self.b.dispatches, 1)
        self.b.disposition = "retry"
        change = self.b.event("correction")
        self.assertEqual(self.p.api("publisher", EVENT, change)[0], 202)
        self.assertEqual(self.p.api("recipient", RECEIPT, proof(change, "retry"))[0], 204)
        self.assertIsNone(self.operator.call("retry", revision=rev, delivery_id=change["delivery_id"]))
        self.assertEqual(self.p.api("publisher", STATUS + change["delivery_id"])[1]["state"], "held")
        self.assertEqual(self.b.dispatches, 2)

    def test_uncertain(self):
        self.controller.fault = "lost"
        self.assertIsNone(self.editor.call("draft", revision=0))
        self.assertEqual(self.controller.forwarded, 1)
        self.assertEqual(self.observe()["revision"], 1)
        self.controller.fault = "invalid"
        self.assertIsNone(self.editor.call("review"))
        self.assertEqual(self.controller.forwarded, 2)
        self.assertEqual(self.editor.call("review"), self.observe())

    def test_audit(self):
        self.active()
        self.assertIsNone(self.auditor.call("pause"))
        self.assertIsNone(self.editor.call("audit"))
        self.assertEqual(self.observe()["state"], "active")
        rows = self.auditor.call("audit")
        self.assertTrue(rows)
        self.assertEqual({r["outcome"] for r in rows}, {"denied", "allowed"})
        for row in rows:
            self.assertEqual(set(row), FIELDS)
        self.denied({"operation":"review","fault":CANARY}, self.editor.headers)
        self.controller.site("inspect")

    def test_retired(self):
        self.assertIsNotNone(self.editor.call("review"))
        self.controller.reset()
        self.assertIsNone(self.editor.call("review"))
        self.assertEqual(self.controller.forwarded, 0)
