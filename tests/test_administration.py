"""Black-box checks against two independent disposable mTLS relationships."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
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


def whitelist(**options):
    if options != {"methods": ["POST"]}:
        raise AssertionError("The client must be POST-only without guest access")
    return lambda fn: fn


def submit_as(p, who, operation, **fields):
    from importlib import import_module
    from exchange_admin.broker import ScopedChannel
    binding = p.adapter.binding
    broker = ScopedChannel(who, binding["tenant_id"], binding["route_id"],
                           lambda path, body: p.api(who, path, body))
    harness = SimpleNamespace(whitelist=whitelist, session=SimpleNamespace(user=who),
                              local=SimpleNamespace(exchange_control=broker))
    with patch.dict(sys.modules, frappe=harness):
        return import_module("exchange_admin.api").submit(operation, **fields)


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

    def queue_before_claim(self):
        e = self.b.event()
        # Lose the grant immediately after durable admission, before the first claim.
        original = self.b.call
        grants = []

        def verify(**args):
            if args["op"] == "grant":
                grants.append(1)
                if len(grants) == 3:
                    return False
            return original(**args)

        with patch.object(self.b, "call", verify):
            self.assertEqual(self.p.api("publisher", EVENT, e)[0], 404)
        self.assertEqual(self.p.api("publisher", STATUS + e["delivery_id"])[1]["state"], "queued")
        return e

    def test_retry_original_only_after_current_authority(self):
        a = self.active()
        e = self.queue_before_claim()
        target = dict(delivery_id=e["delivery_id"])
        self.deny("auditor", "retry", a, **target)
        self.deny("operator", "retry", a, tenant_id=uid(), **target)
        self.deny("operator", "retry", a, route_id=uid(), **target)
        self.deny("operator", "retry", a, delivery_id=uid())
        paused = self.ok("operator", "pause")
        self.deny("operator", "retry", paused, **target)
        resumed = submit_as(self.p, "approver", "resume", revision=paused["revision"], digest=paused["digest"])
        self.assertEqual(resumed["state"], "active")
        self.deny("operator", "retry", a, **target)
        self.b.access = False
        self.deny("operator", "retry", resumed, **target)
        self.b.access = True
        self.assertEqual(self.b.dispatches, 0)
        result = submit_as(self.p, "operator", "retry", revision=resumed["revision"], **target)
        self.assertEqual(result, {"outcome": "allowed"})
        self.assertEqual(set(self.b.acks), {target["delivery_id"]})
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

        harness = SimpleNamespace(whitelist=whitelist,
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

    def test_revocation_during_unconfirmed_dispatch(self):
        self.active()
        event = self.b.event()
        original = self.b.call
        decisions = []

        def interrupt(**args):
            if args["op"] == "dispatch":
                active = self.ok("editor", "review")
                decisions.append(self.ok("recipient", "revoke", active)["state"])
                return None
            return original(**args)

        self.b.call = interrupt
        answer = self.p.api("publisher", EVENT, event)
        self.assertEqual(decisions, ["paused"])
        self.assertEqual(answer, (404, None))
        self.assertEqual(self.b.dispatches, 0)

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

    def test_unregistered_status_independent_of_route(self):
        for state in ("disabled","active","paused"):
            if state == "active":
                self.active()
            if state == "paused":
                self.ok("operator", "pause")
            self.assertEqual(self.p.api("outsider", CAPS), (401, None))

    def test_exhausted_journal_rejects_activation(self):
        granted = self.granted()
        for _ in range(60):
            command(self.p, "operator", "publish", granted)
        self.assertEqual(command(self.p, "approver", "publish", granted)[0], 503)
        self.assertEqual(self.p.api("publisher", CAPS), (404, None))
        trail = self.ok("auditor", "audit")
        self.assertFalse(any(v["operation"] == "publish" and v["outcome"] == "allowed" for v in trail))

    def test_last_slot_cannot_lose_a_dispatch_decision(self):
        self.active()
        for _ in range(59):
            command(self.p, "editor", "review")
        original = self.b.call

        def concurrent_review(**args):
            result = original(**args)
            if args["op"] == "dispatch":
                command(self.p, "editor", "review")
            return result

        self.b.call = concurrent_review
        self.p.api("publisher", EVENT, self.b.event())
        self.assertEqual(self.b.dispatches, 0)

    def test_malformed_success_does_not_reach_frappe(self):
        from importlib import import_module
        harness = SimpleNamespace(whitelist=whitelist,
                                  session=SimpleNamespace(user="approver"), local=SimpleNamespace())
        ready = self.granted()
        active = self.ok("approver", "publish", ready)
        with patch.dict(sys.modules, frappe=harness):
            submit = import_module("exchange_admin.api").submit
            for row in (dict(active, digest=""), dict(active, source=False),
                        dict(active, state="paused"), dict(active, revision=ready["revision"]),
                        dict(active, digest="f"*64)):
                harness.local.exchange_control = SimpleNamespace(
                    user="approver", send=lambda **_: (200, row))
                self.assertIsNone(submit("publish", revision=ready["revision"], digest=ready["digest"]))

    def test_partial_ui_request_cannot_delay_pause(self):
        self.active()
        with self.p.socket("editor", self.p.control_port) as stalled:
            stalled.sendall(b"POST /management/v1/control HTTP/1.1\r\n")
            with ThreadPoolExecutor() as workers:
                pause = workers.submit(command, self.p, "operator", "pause")
                try:
                    self.assertEqual(pause.result(timeout=1.5)[1]["state"], "paused")
                finally:
                    stalled.close()

    @contextmanager
    def block_hub(self, *, writes_only=False):
        import subprocess
        from time import monotonic, sleep
        # Same single-test namespace and lock technique as the 003 concurrency suite.
        with subprocess.Popen(["psql", "-X", "-h", "/tmp/socket", "-d", "postgres",
                               "-qAt", "-v", "ON_ERROR_STOP=1"], text=True,
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL) as conn:
            def sql(query):
                conn.stdin.write(query + "\n")
                conn.stdin.flush()
                return conn.stdout.readline().strip()

            schema = sql("SELECT nspname FROM pg_namespace WHERE nspname ~ '^pilot_[0-9a-f]{32}$' ORDER BY oid DESC LIMIT 1;")
            self.assertRegex(schema, "^pilot_[0-9a-f]{32}$")
            mode = "SHARE" if writes_only else "EXCLUSIVE"
            self.assertEqual(sql(f"BEGIN; LOCK TABLE {schema}.hub IN {mode} MODE; SELECT 1;"), "1")

            def wait_for_block():
                limit = monotonic() + 1.3
                while sql("SELECT EXISTS(SELECT FROM pg_locks WHERE NOT granted AND "
                          "pg_backend_pid() = ANY(pg_blocking_pids(pid)));") != "t":
                    self.assertLess(monotonic(), limit)
                    sleep(0.01)

            try:
                yield wait_for_block
            finally:
                sql("ROLLBACK; SELECT 1;")
                conn.stdin.close()

    def test_pause_during_database_wait(self):
        self.active()
        event = self.b.event()
        self.assertEqual(self.p.api("publisher", EVENT, event)[0], 202)
        with ThreadPoolExecutor() as pool:
            with self.block_hub() as wait_for_block:
                receipt = pool.submit(self.p.api, "recipient", RECEIPT, proof(event))
                wait_for_block()
                paused = pool.submit(self.ok, "operator", "pause").result(timeout=1.0)
                self.ok("approver", "resume", paused)
            self.assertEqual(receipt.result(), (404, None))
        self.assertEqual(self.p.api("publisher", STATUS + event["delivery_id"])[1]["state"], "leased")
        self.assertEqual(self.p.api("recipient", RECEIPT, proof(event))[0], 204)

    def check_control_during_claim(self, revoke):
        active = self.active()
        delivery = self.queue_before_claim()["delivery_id"]
        with ThreadPoolExecutor() as pool:
            # SHARE permits status and SELECT FOR UPDATE but blocks the lease write.
            with self.block_hub(writes_only=True) as wait_for_block:
                retry = pool.submit(command, self.p, "operator", "retry", active, delivery_id=delivery)
                wait_for_block()
                if revoke:
                    stopped = pool.submit(self.ok, "recipient", "revoke", active).result(timeout=1.0)
                    stopped = self.ok("recipient", "grant", stopped)
                else:
                    stopped = pool.submit(self.ok, "operator", "pause").result(timeout=1.0)
                self.assertEqual(stopped["state"], "paused")
                resumed = self.ok("approver", "resume", stopped)
            self.assertEqual(retry.result(), (404, None))
        self.assertEqual(self.b.dispatches, 0)
        self.assertEqual(self.p.api("publisher", STATUS + delivery)[1]["state"], "queued")
        self.ok("operator", "retry", resumed, delivery_id=delivery)
        self.assertEqual(self.b.dispatches, 1)
        self.assertEqual(set(self.b.acks), {delivery})

    def test_pause_during_lease_claim(self):
        self.check_control_during_claim(revoke=False)

    def test_revocation_during_lease_claim(self):
        self.check_control_during_claim(revoke=True)

    def test_valid_read_and_withdrawal_only_under_current_authority(self):
        self.active()
        e = self.b.event()
        self.assertEqual(self.p.api("publisher", EVENT, e)[0], 202)
        self.assertEqual(self.p.api("recipient", RECEIPT, proof(e))[0], 204)
        body = request(e)
        for actor in ("editor", "operator", "approver", "auditor"):
            self.assertEqual(self.p.api(actor, READ, body), (404, None))
        self.assertEqual(self.b.reads, 0)
        self.assertEqual(self.p.api("recipient", READ, body)[0], 200)
        change = self.b.event("correction")
        self.assertEqual(self.p.api("publisher", EVENT, change)[0], 202)
        self.assertEqual(self.p.api("recipient", RECEIPT, proof(change))[0], 204)
        withdrawal = self.b.event("withdrawal")
        paused = self.ok("operator", "pause")
        self.assertEqual(self.p.api("publisher", EVENT, withdrawal), (404, None))
        self.assertEqual(self.b.dispatches, 2)
        self.ok("approver", "resume", paused)
        self.assertEqual(self.p.api("publisher", EVENT, withdrawal)[0], 202)
        self.assertEqual(self.b.dispatches, 3)

    def test_unknown_retry_never_calls_adapter(self):
        active = self.active()
        calls = []
        original = self.b.call
        self.b.call = lambda **kw: calls.append(kw["op"]) or original(**kw)
        self.deny("operator", "retry", active, delivery_id=uid())
        self.assertEqual(calls, [])

    def test_incomplete_adapter_response_retires_session(self):
        self.active()

        def disconnect(_):
            self.p.proc.stdin.close()

        self.p.write = disconnect
        try:
            self.p.api("publisher", CAPS)
        except OSError:
            pass
        self.assertIsNotNone(self.p.proc.wait(timeout=1))

    def test_retry_after_expired_lease_demands_independent_evidence(self):
        from time import sleep
        active = self.active()
        original = self.b.call
        event = self.b.event()
        delivery = event["delivery_id"]
        known = None

        def lost(**args):
            if args["op"] == "lookup":
                return known
            result = original(**args)
            return None if args["op"] == "dispatch" else result

        self.b.call = lost
        self.assertEqual(self.p.api("publisher", EVENT, event)[0], 503)
        self.deny("operator", "retry", active, delivery_id=delivery)
        sleep(30.1)
        self.deny("operator", "retry", active, delivery_id=delivery)
        known = proof(event)
        self.ok("operator", "retry", active, delivery_id=delivery)
        self.assertEqual(self.b.dispatches, 1)
        self.assertEqual(self.p.api("publisher", STATUS+delivery)[1]["state"], "acknowledged")

    def test_only_verified_absence_opens_backoff(self):
        from time import sleep
        active = self.active()
        original = self.b.call
        event = self.b.event()
        delivery = event["delivery_id"]

        def missing(**args):
            if args["op"] == "lookup":
                return {"absent": delivery}
            return None if args["op"] == "dispatch" else original(**args)

        self.b.call = missing
        self.assertEqual(self.p.api("publisher", EVENT, event)[0], 503)
        sleep(30.1)
        self.deny("operator", "retry", active, delivery_id=delivery)
        self.assertEqual(self.p.api("publisher", STATUS+delivery)[1]["state"], "retrying")
        self.deny("operator", "retry", active, delivery_id=delivery)
        sleep(2.1)
        self.b.call = original
        self.ok("operator", "retry", active, delivery_id=delivery)
        self.assertEqual(set(self.b.acks), {delivery})

    def test_operator_expiry_during_queued_retry_blocks_dispatch(self):
        from time import sleep
        instance = Pilot(Boundary())
        instance.operator_lifetime = 2
        instance.autopublish = False
        self.p = self.enterContext(instance)
        self.b = self.p.adapter
        active = self.active()
        delivery = self.queue_before_claim()["delivery_id"]
        original = self.b.call
        grants = []

        def expire_once(**args):
            if args["op"] == "grant":
                grants.append(1)
                if len(grants) == 1:
                    sleep(2.1)
            return original(**args)

        with patch.object(self.b, "call", expire_once):
            self.deny("operator", "retry", active, delivery_id=delivery)
        self.assertEqual(self.b.dispatches, 0)
        self.assertEqual(self.p.api("publisher", STATUS + delivery)[1]["state"], "queued")

    def test_operator_expiry_and_foreign_grants(self):
        from time import sleep
        instance = Pilot(Boundary())
        instance.operator_lifetime = 2
        instance.autopublish = False
        self.p = self.enterContext(instance)
        granted = self.granted()
        self.deny("approver", "publish", granted, tenant_id=uid())
        self.assertEqual(self.ok("editor", "review"), granted)
        self.ok("approver", "publish", granted)
        paused = self.ok("operator", "pause")
        self.deny("approver", "resume", paused, tenant_id=uid())
        self.deny("auditor", "audit", route_id=uid())
        self.assertEqual(self.ok("editor", "review"), paused)
        active = self.ok("approver", "resume", paused)
        sleep(2.1)
        self.deny("operator", "pause")
        self.assertEqual(self.ok("editor", "review"), active)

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
        harness = SimpleNamespace(whitelist=whitelist,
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
        harness = SimpleNamespace(whitelist=whitelist,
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
    def test_fixture_validity_includes_startup_and_ends_with_watchdog(self):
        import subprocess
        import time
        from pilot import identities, ROLES

        with tempfile.TemporaryDirectory(dir="/tmp") as path:
            start = int(time.time())
            identities(Path(path))

            def verified(at):
                result = subprocess.run(
                    ["openssl", "verify", "-CAfile", "ca.pem", "-attime", str(at),
                     "server.pem", *(role + ".pem" for role in ROLES)],
                    cwd=path, timeout=5, capture_output=True)
                return result.returncode == 0

            # A new fixture must work across a two-second clock correction, with no
            # grace in the service and no validity beyond the run budget.
            self.assertTrue(verified(start - 2))
            self.assertTrue(verified(start + 240))
            self.assertFalse(verified(start + 301))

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
