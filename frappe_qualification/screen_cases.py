"""Drive only the browser's UI through the control pipe. Observe actual Rust state separately."""
import json
import sys
import time
import unittest
from uuid import uuid4

import controller
from inspection import paired
from scenarios import approval
from test_administration import command, FIELDS
from test_exchange import EVENT, RECEIPT, STATUS, proof


class InstalledScreen(unittest.TestCase):
    def setUp(self):
        self.c = self.controller
        self.p, self.q, _ = self.c.reset(login=False)
        self.b = self.p.adapter
        self.ui("reset")

    def ui(self, action, **values):
        controller.emit(dict(browser=action, **values))
        reply = json.loads(sys.stdin.readline())
        if "failure" in reply:
            raise AssertionError("browser refusal")
        return reply

    def login(self, actor, width=1280, slot=None, share=None):
        role = ("editor", "approver", "operator", "auditor", "editor")[actor]
        user = f"user{actor}@example.invalid"
        data = self.ui("login", user=user, password=self.c.credentials[user],
                       slot=actor if slot is None else slot, width=width, share=share)
        self.assertEqual(data["role"], role)
        return data

    def observe(self, pilot=None):
        status, view = command(pilot or self.p, "editor", "review")
        self.assertEqual(status, 200)
        return view

    def grant(self, draft):
        first = command(self.p, "publisher", "grant", draft)
        self.assertEqual(first[0], 200)
        both = command(self.p, "recipient", "grant", first[1])
        self.assertEqual(both[0], 200)
        return both[1]

    def screen(self, action, slot, **args):
        return self.ui(action, slot=slot, **args)

    def test_role_and_session(self):
        for width in (360, 1280):
            for actor in (0, 1, 2, 3):
                self.login(actor, width)
                self.screen("signout", actor)
        self.login(0, 360)
        self.assertEqual(self.screen("review", 0), self.observe())
        self.screen("history", 0)
        self.login(0)
        calls = self.c.forwarded
        self.c.site("disable")
        self.screen("refused", 0)
        self.assertEqual(self.c.forwarded, calls)
        self.login(4)
        self.assertEqual(self.screen("review", 4), self.observe(self.q))

    def test_session_retirement(self):
        self.login(0)
        self.c.site("expire")
        self.screen("refused", 0)
        self.assertEqual(self.c.forwarded, 0)
        self.login(0)
        self.c.site("missing")
        self.screen("refused", 0)
        self.assertEqual(self.c.forwarded, 0)
        self.c.site("restore")
        self.login(0)
        self.c.reset(login=False)
        self.screen("refused", 0)
        self.assertEqual(self.c.forwarded, 0)

    def denied(self, actor, **body):
        calls = self.c.forwarded
        self.screen("denials", actor, body=body)
        self.assertEqual(self.c.forwarded, calls + 1)

    def test_full_width(self):
        self.login(0)
        self.assertEqual(self.screen("review", 0), self.observe())
        draft = self.screen("draft", 0)
        self.assertEqual(draft, self.observe())
        both = self.grant(draft)
        self.login(1)
        self.assertEqual(self.screen("review", 1), both)
        self.assertEqual(self.screen("publish", 1), self.observe())
        self.login(2)
        self.assertEqual(self.screen("review", 2), self.observe())
        self.assertEqual(self.screen("pause", 2), self.observe())
        self.assertEqual(self.screen("review", 1), self.observe())
        self.assertEqual(self.screen("resume", 1), self.observe())
        event = self.c.queued()
        self.assertEqual(self.screen("review", 2), self.observe())
        self.assertEqual(self.screen("retry", 2, key=event["delivery_id"]), "accepted")
        self.assertEqual(self.p.api("recipient", RECEIPT, proof(event))[0], 204)
        self.assertEqual(self.b.dispatches, 1)
        self.login(3)
        self.audit_snapshot()

    def test_approval(self):
        self.login(0, 360)
        self.assertEqual(self.screen("review", 0), self.observe())
        draft = self.screen("draft", 0)
        self.assertEqual(draft, self.observe())
        self.assertFalse(draft["source"] or draft["destination"])
        self.login(1, 360)
        self.assertEqual(self.screen("review", 1), draft)
        self.screen("disabled", 1, target="publish")
        both = self.grant(draft)
        self.assertEqual(self.screen("review", 1), both)
        self.denied(0, operation="publish", **approval(both))
        self.assertEqual(self.observe(), both)
        calls = self.c.forwarded
        self.screen("cancel", 1, target="publish")
        self.assertEqual(self.c.forwarded, calls)
        self.login(1, 1280, 5)
        self.assertEqual(self.screen("review", 5), both)
        with paired([self.p], [200, 404], timeout=8, operation="publish", **approval(both)):
            results = self.ui("race")
        self.assertEqual(results.count("active"), 1)
        self.assertEqual(self.observe()["state"], "active")
        rows = command(self.p, "auditor", "audit")[1]
        self.assertEqual(sum(r["operation"] == "publish" and r["outcome"] == "allowed" for r in rows), 1)

    def test_stale(self):
        first = command(self.p, "editor", "draft", self.observe())[1]
        both = self.grant(first)
        self.login(1)
        self.assertEqual(self.screen("review", 1), both)
        self.screen("prompt", 1, target="publish")
        revoked = command(self.p, "publisher", "revoke", both)[1]
        self.screen("stale", 1)
        self.assertEqual(self.observe(), revoked)

    def test_retry_and_pause(self):
        self.p.approve_fixture()
        self.q.approve_fixture()
        original = self.c.queued()
        key = original["delivery_id"]
        foreign = self.c.queued(self.q)["delivery_id"]
        self.login(2, 360)
        self.screen("review", 2)
        self.assertEqual(self.screen("pause", 2), self.observe())
        self.assertEqual(self.observe()["state"], "paused")
        self.screen("disabled", 2, target="retry")
        self.login(1, 360)
        self.screen("review", 1)
        self.assertEqual(self.screen("resume", 1), self.observe())
        def retry(delivery):
            self.assertEqual(self.screen("review", 2), self.observe())
            return self.screen("retry", 2, key=delivery)
        denied = retry(str(uuid4()))
        self.assertEqual(denied, retry(foreign))
        self.assertEqual((self.b.dispatches, self.q.adapter.dispatches), (0, 0))
        self.assertEqual(retry(key), "accepted")
        self.assertEqual(retry(key), denied)
        self.assertEqual(self.p.api("recipient", RECEIPT, proof(original))[0], 204)
        self.assertEqual(retry(key), denied)
        self.assertEqual(self.b.dispatches, 1)
        self.b.disposition = "retry"
        change = self.b.event("correction")
        self.assertEqual(self.p.api("publisher", EVENT, change)[0], 202)
        self.assertEqual(self.p.api("recipient", RECEIPT, proof(change, "retry"))[0], 204)
        self.assertEqual(retry(change["delivery_id"]), denied)
        self.assertEqual(self.p.api("publisher", STATUS + change["delivery_id"])[1]["state"], "held")
        self.assertEqual(self.b.dispatches, 2)
        for value in (key, foreign, change["delivery_id"]):
            self.c.site("inspect", digest=value)

    def test_exhausted(self):
        self.p.approve_fixture()
        self.login(2)
        event = self.b.event()
        key = event["delivery_id"]
        original = self.b.call
        attempts, seen = [], []
        def missing(**args):
            if args["op"] == "lookup":
                return {"absent": key} if seen else None
            if args["op"] == "dispatch":
                attempts.append(args["id"])
                return None
            return original(**args)
        self.b.call = missing
        def retry():
            self.screen("review", 2)
            self.assertNotEqual(self.screen("retry", 2, key=key), "accepted")
        self.assertEqual(self.p.api("publisher", EVENT, event)[0], 503)
        retry()
        for backoff in (2, 4, None):
            time.sleep(30.2)
            seen.append(True)
            retry()
            status = self.p.api("publisher", STATUS + key)[1]["state"]
            self.assertEqual(status, "retrying" if backoff else "held")
            if backoff:
                time.sleep(backoff + .2)
                seen.clear()
                retry()
        retry()
        self.assertEqual(attempts, [key]*3)
        self.assertEqual(self.b.dispatches, 0)

    def test_outage(self):
        self.p.approve_fixture()
        self.login(2)
        self.screen("review", 2)
        self.c.site("stop")
        self.screen("unavailable", 2)
        paused = command(self.p, "operator", "pause")[1]
        self.assertEqual(self.p.api("publisher", EVENT, self.b.event())[0], 404)
        self.c.site("start")
        self.login(2)
        self.assertEqual(self.screen("review", 2), paused)
        self.assertEqual(self.b.dispatches, 0)
        self.assertEqual(paused["state"], "paused")

    def test_ambiguous(self):
        self.login(0)
        self.screen("review", 0)
        self.c.fault = "lost"
        self.screen("double", 0)
        self.assertEqual(self.c.forwarded, 2)
        self.assertEqual(self.observe()["revision"], 1)
        self.c.fault = "invalid"
        self.screen("unavailable", 0)
        self.assertEqual(self.screen("review", 0), self.observe())
        self.screen("late", 0)
        self.assertEqual(self.observe()["revision"], 1)

    def test_cross_tenant(self):
        self.login(0)
        self.login(4, 360)
        self.screen("review", 0)
        first = self.screen("draft", 0)
        other = self.observe(self.q)
        self.assertNotEqual(first, other)
        with paired([self.p, self.q], [200, 200], timeout=8, operation="review"):
            self.assertEqual(self.ui("overlap"), [first, other])
        self.c.fault = "lost"
        self.screen("unavailable", 0)
        self.assertEqual(self.screen("review", 4), other)
        self.screen("signout", 4)
        self.assertEqual(self.screen("review", 0), first)

        self.login(4, slot=6, share=0)
        self.screen("retired", 0)
        self.assertEqual(self.screen("review", 6), other)
        self.screen("signout", 6)
        self.login(0)
        self.assertEqual(self.screen("review", 0), first)
        self.screen("history", 0)

    def audit_snapshot(self):
        rows = self.screen("audit", 3)
        self.assertTrue(rows)
        # The service records the read itself immediately after taking its snapshot.
        after = command(self.p, "auditor", "audit")[1]
        self.assertEqual(rows, after[:-1])
        self.assertEqual((after[-1]["role"], after[-1]["operation"], after[-1]["outcome"]),
                         ("auditor", "audit", "allowed"))
        self.assertTrue(all(set(r) == FIELDS for r in rows))

    def test_audit(self):
        self.login(3, 360)
        self.assertEqual(self.screen("audit", 3), [])
        self.login(0)
        self.screen("review", 0)
        draft = self.screen("draft", 0)
        self.denied(0, operation="audit")
        self.denied(3, operation="draft", revision=draft["revision"])
        self.assertEqual(self.observe(), draft)
        self.audit_snapshot()
        self.screen("safety", 3)
        self.c.site("inspect", digest=draft["digest"])


if __name__ == "__main__":
    controller.main(InstalledScreen)
