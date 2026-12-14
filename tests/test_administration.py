"""Black-box checks against two independent disposable mTLS relationships."""
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
from types import SimpleNamespace
import sys
import tempfile
import unittest
from unittest.mock import patch

from pilot import Pilot
from test_exchange import Boundary, CAPS, EVENT, READ, RECEIPT, STATUS, proof, request, uid

CONTROL = "/management/v1/control"
RETRY = "/management/v1/retry"
FIELDS = {"time", "run", "role", "revision", "operation", "outcome", "counts"}


def command(p, actor, operation, previous=None, **changes):
    binding = p.adapter.binding
    body = dict(operation=operation, tenant_id=binding["tenant_id"], route_id=binding["route_id"])
    if previous is not None:
        body["revision"] = previous["revision"]
        if operation in ("grant", "revoke", "publish", "resume"):
            body["digest"] = previous["digest"]
    body.update(changes)
    return p.api(actor, RETRY if operation == "retry" else CONTROL, body)


class Administration(unittest.TestCase):
    def start(self):
        instance = Pilot(Boundary())
        instance.autopublish = False
        return self.enterContext(instance)

    def setUp(self):
        self.p = self.start()
        self.b = self.p.adapter

    def ok(self, actor, op, state=None, **changes):
        status, result = command(self.p, actor, op, state, **changes)
        self.assertEqual(status, 200)
        return result

    def deny(self, actor, op, state=None, **changes):
        status, body = command(self.p, actor, op, state, **changes)
        self.assertIn(status, (401, 404, 409, 422))
        self.assertIsNone(body)

    def draft(self):
        return self.ok("editor", "draft", {"revision": 0})

    def granted(self):
        return self.ok("recipient", "grant", self.ok("publisher", "grant", self.draft()))

    def active(self):
        return self.ok("approver", "publish", self.granted())

    def test_disabled_even_for_authenticated_publisher(self):
        self.assertEqual(self.p.api("publisher", CAPS), (404, None))
        self.assertEqual(self.p.api("publisher", EVENT, self.b.event()), (404, None))
        self.assertEqual(self.b.dispatches, 0)

    def test_both_opt_ins_and_independent_approval(self):
        draft = self.draft()
        self.assertEqual(draft["state"], "draft")
        self.deny("editor", "grant", draft)
        self.deny("approver", "publish", draft)
        first = self.ok("publisher", "grant", draft)
        self.deny("approver", "publish", first)
        both = self.ok("recipient", "grant", first)
        for role in ("editor", "operator", "auditor", "worker", "publisher", "recipient", "outsider"):
            self.deny(role, "publish", both)
        self.deny("approver", "publish", both, digest="0"*64)
        self.deny("approver", "publish", first)
        self.deny("approver", "publish", both, mapping_pin="other")
        self.assertEqual(self.ok("editor", "review"), both)
        self.assertEqual(self.ok("approver", "publish", both)["state"], "active")

    def test_revision_race_and_redraft(self):
        old = self.granted()
        draft = self.ok("editor", "draft", old)
        self.assertNotEqual(old["digest"], draft["digest"])
        self.deny("approver", "publish", draft)
        self.deny("recipient", "grant", old)
        reviewed = self.ok("recipient", "grant", self.ok("publisher", "grant", draft))
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda _: command(self.p, "approver", "publish", reviewed)[0], range(2)))
        self.assertEqual(results.count(200), 1)
        self.assertEqual(self.ok("editor", "review")["revision"], reviewed["revision"] + 1)

    def test_fresh_route_and_session_scope(self):
        a = self.active()
        other = self.start()
        scope = other.adapter.binding
        self.deny("operator", "pause", tenant_id=scope["tenant_id"])
        self.deny("operator", "retry", a, route_id=scope["route_id"], delivery_id=uid())
        self.deny("approver", "resume", a, tenant_id=scope["tenant_id"])
        self.assertEqual(self.ok("editor", "review"), a)
        self.assertEqual(command(other, "editor", "review")[1]["state"], "disabled")
        self.assertEqual(command(other, "editor", "draft", {"revision": 0})[0], 200)
        self.ok("operator", "pause")
        self.assertEqual(command(other, "editor", "review")[1]["state"], "draft")

    def test_pause_fences_late_read_even_after_resume(self):
        self.active()
        event = self.b.event()
        self.assertEqual(self.p.api("publisher", EVENT, event)[0], 202)
        self.assertEqual(self.p.api("recipient", RECEIPT, proof(event))[0], 204)
        original = self.b.call
        actions = []

        def pause_in_flight(**args):
            result = original(**args)
            if args["op"] == "read":
                paused = self.ok("operator", "pause")
                actions.append(self.ok("approver", "resume", paused)["state"])
            return result

        self.b.call = pause_in_flight
        self.assertEqual(self.p.api("recipient", READ, request(event)), (404, None))
        self.assertEqual(actions, ["active"])

    def test_outage_pause_and_historical_send(self):
        a = self.active()
        self.assertEqual(self.p.api("publisher", CAPS)[0], 200)
        paused = self.ok("operator", "pause")
        self.assertEqual(paused["state"], "paused")
        for who in ("operator", "auditor", "editor"):
            self.deny(who, "resume", paused)
        self.deny("approver", "resume", a)
        self.deny("operator", "draft", paused)
        self.assertEqual(self.p.api("publisher", EVENT, self.b.event("withdrawal")), (404, None))
        self.assertEqual(self.b.dispatches, 0)
        self.assertEqual(self.ok("editor", "review"), paused)
        revoked = self.ok("recipient", "revoke", paused)
        self.deny("approver", "resume", revoked)
        self.assertEqual(self.p.api("recipient", CAPS), (404, None))

    def test_grant_revocation_and_outage(self):
        active = self.active()
        self.b.access = False
        self.assertEqual(self.p.api("publisher", CAPS), (404, None))
        self.b.access = True
        after = self.ok("publisher", "revoke", active)
        self.assertNotEqual(after["state"], "active")
        self.assertEqual(self.p.api("publisher", CAPS), (404, None))
        self.deny("approver", "resume", after)
        self.deny("recipient", "grant", active)

    def test_retry_original_only_after_current_authority(self):
        a = self.active()
        e = self.b.event()
        target = dict(delivery_id=e["delivery_id"])
        # Lose the grant immediately after durable admission, before the first claim.
        original = self.b.call
        grants = []

        def verify(**args):
            if args["op"] == "grant":
                grants.append(1)
                if len(grants) == 3:
                    return False
            return original(**args)

        self.b.call = verify
        self.assertEqual(self.p.api("publisher", EVENT, e)[0], 404)
        self.assertEqual(self.p.api("publisher", STATUS + e["delivery_id"])[1]["state"], "queued")
        self.deny("auditor", "retry", a, **target)
        self.deny("operator", "retry", a, delivery_id=uid())
        paused = self.ok("operator", "pause")
        self.deny("operator", "retry", paused, **target)
        resumed = self.ok("approver", "resume", paused)
        self.deny("operator", "retry", a, **target)
        self.b.access = False
        self.deny("operator", "retry", resumed, **target)
        self.b.access = True
        self.assertEqual(self.b.dispatches, 0)
        self.ok("operator", "retry", resumed, **target)
        self.assertEqual(set(self.b.acks), {e["delivery_id"]})
        self.deny("operator", "retry", resumed, **target)
        self.assertEqual(self.p.api("recipient", RECEIPT, proof(e))[0], 204)
        self.deny("operator", "retry", resumed, **target)
        self.assertEqual(self.b.dispatches, 1)

    def test_retry_never_lifts_a_hold(self):
        a = self.active()
        e = self.b.event()
        self.assertEqual(self.p.api("publisher", EVENT, e)[0], 202)
        self.assertEqual(self.p.api("recipient", RECEIPT, proof(e))[0], 204)
        self.b.disposition = "retry"
        change = self.b.event("correction")
        self.assertEqual(self.p.api("publisher", EVENT, change)[0], 202)
        self.assertEqual(self.p.api("recipient", RECEIPT, proof(change, "retry"))[0], 204)
        self.deny("operator", "retry", a, delivery_id=change["delivery_id"])
        self.assertEqual(self.p.api("publisher", STATUS + change["delivery_id"])[1]["state"], "held")
        self.assertEqual(self.b.dispatches, 2)

    def test_audit_shape_and_rejected_operations(self):
        a = self.active()
        self.deny("auditor", "pause")
        self.deny("operator", "audit")
        self.deny("auditor", "draft", a)
        self.deny("editor", "review", note="synthetic-private-marker")
        self.deny("operator", "retain", a)
        for role in ("editor", "auditor", "operator", "approver"):
            self.assertNotEqual(self.p.api(role, READ, request(self.b.event()))[0], 200)
        trail = self.ok("auditor", "audit")
        for row in trail:
            self.assertEqual(set(row), FIELDS)
        self.assertTrue(any(v["operation"] == "publish" and v["outcome"] == "allowed" for v in trail))
        self.assertTrue(any(v["operation"] == "pause" and v["outcome"] == "denied" for v in trail))
        self.assertTrue(any(v["operation"] == "invalid" for v in trail))
        for secret in [*self.b.binding.values(), "synthetic-private-marker", a["digest"]]:
            self.assertNotIn(secret, json.dumps(trail))
        self.assertEqual(self.ok("editor", "review"), a)

    def test_retired_approval_is_not_portable(self):
        granted = self.granted()
        replacement = Pilot(self.b)
        replacement.autopublish = False
        self.p.stop()
        self.p = self.enterContext(replacement)
        fresh = self.granted()
        self.assertNotEqual(fresh["digest"], granted["digest"])
        self.deny("approver", "publish", granted)
        self.assertEqual(self.p.api("publisher", CAPS), (404, None))

    def test_two_active_tenants_and_client_workflow(self):
        self.assertTrue(Path("/tests/exchange_admin/broker.py").is_file())
        from exchange_admin.broker import ScopedChannel
        from importlib import import_module

        other = self.start()
        def login(p, who):
            binding = p.adapter.binding
            harness.session.user = who
            harness.local.exchange_control = ScopedChannel(
                who, binding["tenant_id"], binding["route_id"],
                lambda path, body: p.api(who, path, body))

        harness = SimpleNamespace(whitelist=lambda **kw: (lambda fn: fn),
                                  session=SimpleNamespace(user="Guest"), local=SimpleNamespace())
        with patch.dict(sys.modules, frappe=harness):
            submit = import_module("exchange_admin.api").submit
            for p in (self.p, other):
                login(p, "editor")
                draft = submit("draft", revision=0)
                self.assertEqual(draft["state"], "draft")
                one = command(p, "publisher", "grant", draft)[1]
                ready = command(p, "recipient", "grant", one)[1]
                self.assertIsNone(submit("publish", revision=ready["revision"], digest=ready["digest"]))
                login(p, "approver")
                active = submit("publish", revision=ready["revision"], digest=ready["digest"])
                self.assertEqual(active["state"], "active")
            login(self.p, "operator")
            self.assertEqual(submit("pause")["state"], "paused")
            self.assertEqual(self.p.api("publisher", CAPS), (404, None))
            self.assertEqual(other.api("publisher", CAPS)[0], 200)
            login(other, "auditor")
            self.assertFalse(any(v["operation"] == "pause" for v in submit("audit")))
            login(self.p, "auditor")
            self.assertTrue(any(v["operation"] == "pause" for v in submit("audit")))
            self.assertIsNone(submit("pause"))

    def test_pausing_during_final_grant_does_not_strand_the_lease(self):
        self.active()
        e = self.b.event()
        grants = []
        original = self.b.call

        def pause_once(**args):
            if args["op"] == "grant":
                grants.append(1)
                if len(grants) == 4:
                    self.ok("operator", "pause")
            return original(**args)

        self.b.call = pause_once
        self.assertEqual(self.p.api("publisher", EVENT, e), (404, None))
        self.assertEqual(self.b.dispatches, 0)
        paused = self.ok("operator", "review")
        resumed = self.ok("approver", "resume", paused)
        self.ok("operator", "retry", resumed, delivery_id=e["delivery_id"])
        self.assertEqual(self.b.dispatches, 1)

    def test_audit_failure_cannot_publish(self):
        granted = self.granted()
        # The fixed capacity is per disposable process. Losing the trail retires the route.
        for _ in range(65):
            command(self.p, "auditor", "pause")
        self.assertEqual(command(self.p, "approver", "publish", granted)[0], 503)
        self.assertEqual(self.p.api("publisher", CAPS), (404, None))

    def test_client_uses_session_bound_transport(self):
        self.assertTrue(Path("/tests/exchange_admin/api.py").is_file())
        from importlib import import_module
        harness = SimpleNamespace(whitelist=lambda **kw: (lambda fn: fn),
                                  session=SimpleNamespace(user="editor"), local=SimpleNamespace())
        with patch.dict(sys.modules, frappe=harness):
            client = import_module("exchange_admin.api")
            harness.local.exchange_control = SimpleNamespace(
                user="editor", send=lambda **data: command(self.p, "editor", **data))
            saved = client.submit("draft", revision=0)
            self.assertEqual(saved["state"], "draft")
            self.assertEqual(client.submit("review"), saved)
            harness.session.user = "approver"
            self.assertIsNone(client.submit("review"))
            harness.session.user = "Guest"
            self.assertIsNone(client.submit("review"))
            harness.session.user = "editor"
            self.assertIsNone(client.submit("grant", revision=1, digest=saved["digest"]))
            harness.local.exchange_control = None
            self.assertIsNone(client.submit("review"))

    def test_frappe_loss_does_not_lift_pause(self):
        self.active()
        paused = self.ok("operator", "pause")
        self.assertTrue(Path("/tests/exchange_admin/api.py").is_file())
        from importlib import import_module
        harness = SimpleNamespace(whitelist=lambda **kw: (lambda fn: fn),
                                  session=SimpleNamespace(user="operator"), local=SimpleNamespace())
        with patch.dict(sys.modules, frappe=harness):
            client = import_module("exchange_admin.api")
            self.assertIsNone(client.submit("review"))
            broker = SimpleNamespace(user="operator", send=lambda **data: command(self.p, "operator", **data))
            harness.local.exchange_control = broker
            self.assertEqual(client.submit("review"), paused)
            self.assertIsNone(client.submit("resume", revision=paused["revision"], digest=paused["digest"]))
            broker.send = lambda **_: (200, {"payload": "never-forward"})
            self.assertIsNone(client.submit("review"))
            self.assertEqual(self.ok("editor", "review"), paused)


class Expiry(unittest.TestCase):
    def test_clock_and_teardown(self):
        import runpy
        ns = runpy.run_path("/retention.py")
        self.assertIn("Custody", ns)
        day = ns["DAY"]
        with tempfile.TemporaryDirectory(dir="/tmp") as path:
            root = Path(path)
            names = {"ledger", "backup", "key", "audit", "export", "credential"}
            for stop in (False, True):
                for name in names:
                    (root/name).write_bytes(b"synthetic")
                clock = ns["Custody"](root, start=100)
                self.assertTrue(clock.check(100 + day - 1))
                self.assertEqual({p.name for p in root.iterdir()}, names)
                if stop:
                    self.assertFalse(clock.check(105 + day, teardown=True))
                else:
                    self.assertFalse(clock.check(100 + day))
                    self.assertEqual({p.name for p in root.iterdir()}, {"audit", "export"})
                    self.assertFalse(clock.check(100 + 30*day - 1))
                    self.assertEqual(len(list(root.iterdir())), 2)
                    self.assertFalse(clock.check(100 + 30*day))
                self.assertFalse(clock.check(101))
                self.assertFalse(any(root.iterdir()))

    def test_early_teardown_and_clock_rollback(self):
        import runpy
        ns = runpy.run_path("/retention.py")
        self.assertIn("Custody", ns)
        with tempfile.TemporaryDirectory(dir="/tmp") as path:
            root = Path(path)
            for now, stop in ((102, True), (99, False)):
                custody = ns["Custody"](root, start=100)
                (root/"backup").write_bytes(b"ciphertext")
                (root/"export").write_bytes(b"redacted")
                self.assertFalse(custody.check(now, teardown=stop))
                self.assertFalse(custody.check(110))
                self.assertFalse(any(root.iterdir()))
