"""Real terminal, independent Rust control and receiver observations."""
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import re
import sys
import time
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), "/tests"]
from test_administration import command, FIELDS, submit_as
from test_exchange import Boundary, CAPS, EVENT, RECEIPT, READ, STATUS, proof, request


class Participant(unittest.TestCase):
    def start(self):
        p = self.transport.AssignedPilot(Boundary())
        p.autopublish = False
        return self.enterContext(p)

    def setUp(self):
        self.assertTrue((HERE / "transport.py").is_file(), "participant transport unavailable")
        import transport
        self.transport = transport
        self.p = self.start()
        self.a = transport.Provision(self.p, "North", "Harbor")

    def client(self, side="source", provision=None):
        terminal = (provision or self.a).launch(side)
        return self.enterContext(terminal)

    def ok(self, role="editor", op="review", state=None, p=None):
        status, result = command(p or self.p, role, op, state)
        self.assertEqual(status, 200)
        return result

    def draft(self, p=None):
        return self.ok("editor", "draft", {"revision": 0}, p)

    def prompt(self, c, action):
        view = c.ask("review")
        self.assertIn("revision=", view)
        confirmation = self.choose(c, action)
        msg = self.last_prompt
        self.assertIn(view.split(" | ")[0], msg)
        self.assertIn(re.search(r"revision=\d+", view).group(), msg)
        impact = ("Independent approval" if action == "grant" else
                  "Pauses" if " | active " in view else "Removes")
        self.assertIn(impact, msg)
        return confirmation

    def choose(self, c, action):
        self.last_prompt = msg = c.ask(action)
        self.assertIn(action, msg)
        challenge = re.search(r"confirm [a-f0-9]{12}\Z", msg)
        self.assertIsNotNone(challenge)
        return challenge.group()

    def test_four_assignments(self):
        other = self.start()
        b = self.transport.Provision(other, "South", "Garden")
        views = [(self.client(s, a), s, a, p, tenant, route)
                 for a, p, tenant, route in [(self.a, self.p, "North", "Harbor"),
                                             (b, other, "South", "Garden")]
                 for s in ("source", "destination")]
        for c, s, _, p, tenant, route in views:
            view = c.ask("review")
            for field in (s, tenant, route, "disabled", "revision=0", "no draft",
                          "source=no", "destination=no"):
                self.assertIn(field, view)
            self.assertTrue(view.startswith(f"Tenant {tenant} Route {route} {s} | "))
            self.assertNotIn("grant", view)
            self.assertNotIn("confirm ", c.ask("grant"))
            self.assertNotIn(p.adapter.binding["tenant_id"], view)
        for p in (self.p, other):
            self.draft(p)
        for c, _, _, p, _, _ in views:
            view = c.ask("review")
            self.assertIn(self.ok(p=p)["digest"], view)
            self.assertIn("revision=1", view)
            self.assertIn("grant", view)

    def test_private_channels_outside_command_line(self):
        terminal = self.client()
        for child, script in zip(terminal.processes, ("client.py", "session.py"), strict=True):
            command = (Path("/proc") / str(child.pid) / "cmdline").read_bytes()
            self.assertEqual(command.split(b"\0")[2:], [bytes(HERE / script), b""])
        self.assertIn("disabled", terminal.ask("review"))

    def test_refuse_command_line_channel(self):
        import socket
        import subprocess
        child, observer = socket.socketpair(type=socket.SOCK_SEQPACKET)
        with observer:
            observer.shutdown(socket.SHUT_WR)
            with child:
                handle = child.fileno()
                result = subprocess.run(
                    [sys.executable, "-IBu", str(HERE / "client.py"), str(handle)],
                    input=b"invalid\n", capture_output=True, pass_fds=(handle,),
                    timeout=3, env={})
            observer.settimeout(1)
            self.assertEqual(observer.recv(64), b"")
            self.assertEqual(result.stdout + result.stderr, b"")

    def test_reject_invalid_channel_header(self):
        import subprocess
        for script, handles in (("client.py", [1]), ("session.py", [3, 3]),
                                ("client.py", [0xffffffff]), ("session.py", [])):
            data = b"".join(n.to_bytes(4, "big") for n in handles)
            result = subprocess.run([sys.executable, "-IBu", str(HERE / script)],
                                    input=data + b"tag\n", capture_output=True,
                                    timeout=3, env={})
            self.assertEqual(result.returncode, 0)
            self.assertEqual(result.stdout + result.stderr, b"")

    def test_process_boundaries(self):
        a, b = self.client(), self.client("destination")
        self.assertEqual(len({p.pid for p in [*a.processes, *b.processes]}), 4)
        sockets = set()
        for proc in [*a.processes, *b.processes]:
            path = Path("/proc") / str(proc.pid)
            status = (path / "status").read_text()
            self.assertIn("NoNewPrivs:\t1", status)
            self.assertRegex(status, r"Seccomp_filters:\s+[2-9]")
            descriptors = {int(p.name): str(p.readlink()) for p in (path / "fd").iterdir()}
            for n in range(3):
                self.assertTrue(descriptors.pop(n).startswith("pipe:["))
            extra = set(descriptors.values())
            self.assertEqual(len(extra), len(descriptors))
            expected = 1 if proc in (a.process, b.process) else 2
            self.assertEqual(len(extra), expected)
            self.assertTrue(all(s.startswith("socket:[") for s in extra))
            self.assertTrue(sockets.isdisjoint(extra))
            sockets.update(extra)
            self.assertNotIn(b"key", (path / "cmdline").read_bytes())
            self.assertEqual((path / "environ").read_bytes(), b"")
        self.assertIn("disabled", b.ask("review"))

    def test_bad_or_swapped_binding(self):
        for side in ["editor", "", None, "source\n", "publisher", "destination "]:
            with self.assertRaises(ValueError):
                self.a.launch(side)
        c = self.client()
        with patch.dict(self.p.clients, publisher=self.p.clients["recipient"]):
            self.assertNotIn("revision=", c.ask("review"))
        with patch.dict(self.p.adapter.binding, tenant_id="wrong"):
            self.assertNotIn("revision=", c.ask("review"))
        with patch.object(self.p, "control_port", self.p.port):
            self.assertNotIn("revision=", c.ask("review"))
        self.assertEqual(self.ok()["revision"], 0)

    def test_restricted_input(self):
        self.draft()
        c = self.client()
        before = len(self.ok("auditor", "audit"))
        for op in ("draft", "grant source", "review tenant", "pause", "resume",
                   "publish", "audit", "retry", "receipt", "read", "submit", "review ",
                   '{"operation":"grant","operation":"review"}', "grant " + "x"*300):
            result = c.ask(op)
            self.assertNotIn("revision=", result)
            self.assertNotIn("confirm ", result)
            self.assertNotIn("x"*30, result)
        self.assertEqual(len(self.ok("auditor", "audit")), before + 1)
        for role in ("editor", "operator", "approver", "auditor"):
            for op in ("grant", "revoke"):
                self.assertIsNone(submit_as(self.p, role, op))

    def test_cancel_and_replacement(self):
        initial = self.draft()
        c = self.client()
        for obsolete in ("cancel", "review", "bad", "confirm deadbeef0000", "grant"):
            confirm = self.prompt(c, "grant")
            c.ask(obsolete)
            self.assertNotIn("confirmed", c.ask(confirm))
        old = self.prompt(c, "grant")
        c.close()
        self.assertTrue(all(proc.poll() is not None for proc in c.processes))
        new = self.client()
        self.assertNotIn("confirmed", new.ask(old))
        self.assertEqual(self.ok(), initial)

    def test_assignment_cannot_be_replaced(self):
        app = self.client()
        for tag in ("bad name", "", "North\n", "North\x1b[2J", "x"*70):
            with self.assertRaises(ValueError):
                self.transport.Provision(self.p, tag, "Harbor")
        with patch.dict(self.p.clients, recipient=self.p.clients["publisher"]):
            with self.assertRaises(ValueError):
                self.transport.Provision(self.p, "South", "Garden")
        self.a.close()
        self.assertTrue(all(p.poll() is not None for p in app.processes))
        with self.assertRaises(ValueError):
            self.a.launch("source")

    def test_early_exit_and_wrong_confirmation(self):
        self.draft()
        c = self.client()
        self.assertNotIn("confirm ", c.ask("grant"))
        token = self.prompt(c, "grant")
        self.assertNotIn("confirmed", c.ask(token+" "))
        self.assertNotIn("confirmed", c.ask(token))
        c.ask("review")
        c.ask("grant")
        c.processes[0].stdin.close()
        for proc in c.processes:
            self.assertEqual(proc.wait(timeout=3), 0)
        self.assertEqual(self.ok()["revision"], 1)




    def grant_both(self, first="source"):
        other = "destination" if first == "source" else "source"
        self.draft()
        for side in (first, other):
            c = self.client(side)
            self.assertIn("confirmed grant", c.ask(self.prompt(c, "grant")))
        return self.ok()

    def test_independent_grants_and_publication(self):
        self.draft()
        other = self.start()
        north, south = self.client(), self.client("destination",
            self.transport.Provision(other, "South", "Garden"))
        self.draft(other)
        for c, p, side in ((north, self.p, "source"), (south, other, "destination")):
            original = self.ok(p=p)
            token = self.prompt(c, "grant")
            self.assertIn("confirmed grant", c.ask(token))
            self.assertNotIn("confirmed", c.ask(token))
            after = self.ok(p=p)
            self.assertEqual(after, dict(original, revision=2, **{side: True}))
            self.assertEqual(command(p, "approver", "publish", after)[0], 404)
            self.assertNotIn("grant", c.ask("review"))
            self.assertNotIn("confirm ", c.ask("grant"))
        for c, p in ((self.client("destination"), self.p),
                     (self.client("source", self.transport.Provision(other, "South", "Garden")), other)):
            self.assertIn("confirmed grant", c.ask(self.prompt(c, "grant")))
            both = self.ok(p=p)
            self.assertTrue(both["source"] and both["destination"])
            self.assertEqual(both["state"], "draft")
            self.assertEqual(command(p, "editor", "publish", both)[0], 404)
            self.assertEqual(self.ok("approver", "publish", both, p)["state"], "active")

    def race(self, snapshot):
        from threading import Barrier
        gate = Barrier(2, timeout=4)
        original = self.transport.exchange
        observed = []

        def aligned(context, port, body, deadline):
            observed.append((body["revision"], body["digest"]))
            gate.wait()
            return original(context, port, body, deadline)

        def approval(operation):
            observed.append((snapshot["revision"], snapshot["digest"]))
            gate.wait()
            return command(self.p, "approver", operation, snapshot)

        self.addCleanup(self.assertEqual, observed, [(snapshot["revision"], snapshot["digest"])]*2)
        return patch.object(self.transport, "exchange", side_effect=aligned), approval

    def test_concurrent_grants(self):
        original = self.draft()
        clients = [self.client(), self.client("destination")]
        tokens = [self.prompt(c, "grant") for c in clients]
        sync, _ = self.race(original)
        with sync, ThreadPoolExecutor(2) as pool:
            answers = list(pool.map(lambda pair: pair[0].ask(pair[1]), zip(clients, tokens)))
        self.assertEqual(sum("confirmed grant" in a for a in answers), 1)
        self.assertEqual(sum("refused" in a for a in answers), 1)
        after = self.ok()
        self.assertEqual(after["revision"], 2)
        self.assertEqual(after["digest"], original["digest"])
        self.assertNotEqual(after["source"], after["destination"])
        loser = clients[int(after["source"])]
        self.assertNotIn("confirm ", loser.ask("grant"))
        self.assertIn("confirmed grant", loser.ask(self.prompt(loser, "grant")))
        rows = self.ok("auditor", "audit")
        grants = [r for r in rows if r["operation"] == "grant"]
        self.assertEqual(sorted(r["outcome"] for r in grants), ["allowed", "allowed", "denied"])
        self.assertEqual({r["revision"] for r in grants}, {2, 3})

    def test_replacement_and_old_prompt(self):
        self.draft()
        a, b = self.client(), self.client("destination")
        self.assertIn("confirmed grant", a.ask(self.prompt(a, "grant")))
        token = self.prompt(b, "grant")
        review = self.ok()
        new = self.ok("editor", "draft", review)
        self.assertNotEqual(new["digest"], review["digest"])
        self.assertIn("refused", b.ask(token))
        self.assertEqual(self.ok(), new)
        self.assertFalse(new["source"] or new["destination"])
        self.assertIn(new["digest"], b.ask("review"))
        self.assertNotIn("confirmed", b.ask(token))

    def test_withdraw_active_and_regrant(self):
        active = self.ok("approver", "publish", self.grant_both())
        a, b = self.client(), self.client("destination")
        token = self.prompt(a, "revoke")
        self.assertIn("confirmed revoke", a.ask(token))
        paused = self.ok()
        self.assertEqual(paused, dict(active, state="paused", revision=5, source=False))
        self.assertEqual(command(self.p, "approver", "resume", paused)[0], 404)
        self.assertIn("confirmed revoke", b.ask(self.prompt(b, "revoke")))
        self.assertEqual(self.ok()["state"], "paused")
        for c in a, b:
            self.assertIn("confirmed grant", c.ask(self.prompt(c, "grant")))
            self.assertEqual(self.ok()["state"], "paused")
        self.assertEqual(self.ok("approver", "resume", self.ok())["state"], "active")

    def test_withdraw_on_draft_and_race_approval(self):
        both = self.grant_both("destination")
        c = self.client("destination")
        self.assertIn("confirmed revoke", c.ask(self.prompt(c, "revoke")))
        self.assertEqual(self.ok(), dict(both, revision=4, destination=False))
        self.assertIn("confirmed grant", c.ask(self.prompt(c, "grant")))
        snap = self.ok()
        token = self.prompt(c, "revoke")
        sync, approval = self.race(snap)
        with sync, ThreadPoolExecutor(2) as pool:
            send = pool.submit(c.ask, token)
            status, _ = approval("publish")
            answer = send.result()
        self.assertEqual(self.ok()["revision"], snap["revision"]+1)
        if status == 200:
            self.assertIn("refused", answer)
            self.assertIn("operator", answer)
            self.assertEqual(self.ok("operator", "pause")["state"], "paused")
        else:
            self.assertIn("confirmed revoke", answer)
            self.assertEqual(self.ok()["state"], "draft")

    def test_withdraw_in_flight(self):
        self.ok("approver", "publish", self.grant_both())
        b = self.p.adapter
        event = b.event()
        self.assertEqual(self.p.api("publisher", EVENT, event)[0], 202)
        self.assertEqual(self.p.api("recipient", RECEIPT, proof(event))[0], 204)
        c = self.client("destination")
        token = self.prompt(c, "revoke")
        actions = []
        original = b.call

        def withdraw(**args):
            result = original(**args)
            if args["op"] == "read":
                actions.append(c.ask(token))
            return result

        with patch.object(b, "call", withdraw):
            self.assertEqual(self.p.api("recipient", READ, request(event)), (404, None))
        self.assertIn("confirmed revoke", actions[0])
        self.assertEqual(self.ok()["state"], "paused")
        self.assertEqual(self.p.api("publisher", EVENT, b.event("withdrawal"))[0], 404)
        self.assertEqual(self.p.api("recipient", CAPS)[0], 404)
        self.assertEqual(b.dispatches, 1)
        self.assertEqual(set(b.acks), {event["delivery_id"]})

    def test_no_queued_effect(self):
        active = self.ok("approver", "publish", self.grant_both())
        b = self.p.adapter
        e = b.event()
        original = b.call
        checks = []

        def deny(**args):
            if args["op"] == "grant":
                checks.append(1)
                if len(checks) == 3:
                    return False
            return original(**args)

        with patch.object(b, "call", deny):
            self.assertEqual(self.p.api("publisher", EVENT, e)[0], 404)
        self.assertEqual(len(checks), 3)
        key = e["delivery_id"]
        self.assertEqual(self.p.api("publisher", STATUS+key)[1]["state"], "queued")
        c = self.client()
        self.assertIn("confirmed revoke", c.ask(self.prompt(c, "revoke")))
        for snap in (active, self.ok()):
            status, _ = command(self.p, "operator", "retry", snap, delivery_id=e["delivery_id"])
            self.assertEqual(status, 404)
        self.assertEqual(b.dispatches, 0)
        self.assertIn("confirmed grant", c.ask(self.prompt(c, "grant")))
        resumed = self.ok("approver", "resume", self.ok())
        self.assertEqual(command(self.p, "operator", "retry", resumed, delivery_id=key)[0], 200)
        self.assertEqual(set(b.acks), {key})
        self.assertEqual(b.dispatches, 1)

    def test_unsafe_policy(self):
        base = dict(state="draft", revision=1, source=False, destination=False, digest="1"*64)
        variants = [dict(base, **bad) for bad in (
            {"state": "active"}, {"revision": True}, {"revision": -1},
            {"revision": 2**64}, {"revision": 0}, {"source": 1},
            {"destination": None}, {"state": "disabled"}, {"digest": "F"*64},
            {"digest": "1"*63}, {"extra": "UNTRUSTED"}, {"state": "draft\n"})]
        unsafe = [json.dumps(v).encode() for v in variants]
        unsafe += [b"{}", b"[false]", b"x"*4097,
                   b'{"state":"draft",'+json.dumps(base).encode()[1:]]
        c = self.client()
        self.draft()
        old = self.prompt(c, "grant")
        for data in unsafe:
            with patch.object(self.transport, "exchange", return_value=(200, data)):
                result = c.ask("review")
                self.assertNotIn("revision=", result)
                self.assertNotIn("UNTRUSTED", result)
                self.assertNotIn("confirm ", c.ask("grant"))
        self.assertNotIn("confirmed", c.ask(old))
        self.assertEqual(self.ok()["revision"], 1)

    def test_framing_and_no_redirect(self):
        raw = (b"HTTP/1.1 200 OK\r\nCache-Control: no-store\r\nConnection: close\r\n"
               b"Content-Type: application/json\r\nContent-Length: 2\r\n\r\n{}")
        self.assertEqual(self.transport.parse(raw), (200, b"{}"))
        for data in (raw[:-1], raw+b"!", raw.replace(b"200 OK", b"302 Found"),
                     raw.replace(b"no-store", b"public"),
                     raw.replace(b"Content-Length", b"Content-Length: 2\r\nContent-Length"),
                     raw.replace(b"2\r\n", b"2\r\nTransfer-Encoding: chunked\r\n")):
            with self.assertRaises(ValueError):
                self.transport.parse(data)

    def test_lost_reply_after_commit(self):
        self.ok("approver", "publish", self.grant_both())
        c = self.client()
        prompt = self.prompt(c, "revoke")
        original = self.transport.exchange
        calls = []

        def dropped(*args):
            calls.append(original(*args)[0])
            raise TimeoutError("PRIVATE_MARKER")

        with patch.object(self.transport, "exchange", side_effect=dropped):
            answer = c.ask(prompt)
            self.assertIn("unknown", answer)
            self.assertIn("operator", answer)
            self.assertNotIn("PRIVATE", answer)
            self.assertNotIn("confirmed", c.ask(prompt))
        self.assertEqual(calls, [200])
        self.assertEqual(self.ok()["state"], "paused")
        now = c.ask("review")
        self.assertIn("paused", now)
        self.assertNotIn("confirmed", now)
        rows = self.ok("auditor", "audit")
        self.assertTrue(all(set(r) == FIELDS for r in rows))
        self.assertEqual(sum(r["operation"] == "revoke" for r in rows), 1)
        self.assertNotIn(self.ok()["digest"], json.dumps(rows))

    def test_mismatched_transition(self):
        snap = self.draft()
        c = self.client()
        for change in ({"revision": 3}, {"digest": "f"*64}, {"destination": True},
                       {"source": False}, {"state": "paused"}):
            token = self.prompt(c, "grant")
            data = dict(snap, source=True, revision=2)
            data.update(change)
            response = 200, json.dumps(data).encode()
            with patch.object(self.transport, "exchange", return_value=response):
                self.assertIn("unknown", c.ask(token))
            self.assertNotIn("confirm ", c.ask("grant"))
        self.assertEqual(self.ok(), snap)

    def test_expiry_and_recording_capacity(self):
        self.draft()
        c = self.client()
        token = self.prompt(c, "grant")
        with patch.object(self.a, "expires", time.monotonic()-1):
            self.assertIn("expired", c.ask(token))
        self.assertFalse(self.ok()["source"])
        d = self.client()
        for _ in range(64):
            if "revision=" not in d.ask("review"):
                break
        self.assertNotIn("revision=", d.ask("review"))
        self.assertNotIn("confirm ", d.ask("grant"))
        self.assertEqual(command(self.p, "editor", "review")[0], 503)
        self.assertEqual(len(self.ok("auditor", "audit")), 64)

    def test_post_send_reply_shape_and_timeout(self):
        self.draft()
        c = self.client()
        for response in [(302, b""), (503, b"untrusted"), (200, b""), (200, b'{"state":1}')]:
            token = self.prompt(c, "grant")
            with patch.object(self.transport, "exchange", return_value=response):
                self.assertIn("unknown", c.ask(token))
            self.assertNotIn("confirmed", c.ask(token))
        self.assertFalse(self.ok()["source"])

    def test_explicit_denial_and_urgent_pause(self):
        active = self.ok("approver", "publish", self.grant_both())
        c = self.client()
        token = self.prompt(c, "revoke")
        with patch.object(self.transport, "exchange", return_value=(404, b"")):
            answer = c.ask(token)
        self.assertIn("refused", answer)
        self.assertIn("operator", answer)
        self.assertNotIn("paused", answer)
        self.assertEqual(self.ok(), active)
        self.assertEqual(self.ok("operator", "pause")["state"], "paused")

    def test_prior_prompt_and_foreign_input(self):
        self.draft()
        a, b = self.client(), self.client("destination")
        t1 = self.prompt(a, "grant")
        t2 = self.prompt(b, "grant")
        self.assertNotEqual(t1, t2)
        self.assertNotIn("confirmed", b.ask(t1))
        self.assertNotIn("confirmed", a.ask(t2))
        self.assertNotIn("confirmed", b.ask(t2))
        self.assertFalse(self.ok()["destination"])
        self.assertFalse(self.ok()["source"])

    def test_identical_double_submit(self):
        self.draft()
        c = self.client()
        token = self.prompt(c, "grant")
        with ThreadPoolExecutor(2) as pool:
            results = list(pool.map(c.ask, [token, token]))
        self.assertEqual(sum("confirmed" in answer for answer in results), 1)
        grants = [r for r in self.ok("auditor", "audit") if r["operation"] == "grant"]
        self.assertEqual(len(grants), 1)

    def test_deadline_includes_every_transport_step(self):
        class Slow:
            def __init__(self):
                self.seen = []

            def settimeout(self, amount):
                self.seen.append(amount)

            def recv(self, count):
                return b"x"

        peer = Slow()
        with patch.object(self.transport.time, "monotonic", side_effect=[1.5, 3.0, 5.0]):
            with self.assertRaises(TimeoutError):
                self.transport.receive(peer, 5.0)
        self.assertEqual(peer.seen, [3.5, 2.0])

    def test_revoke_races_resume(self):
        self.ok("approver", "publish", self.grant_both())
        snap = self.ok("operator", "pause")
        c = self.client()
        token = self.prompt(c, "revoke")
        sync, approval = self.race(snap)
        with sync, ThreadPoolExecutor(2) as pool:
            choice = pool.submit(c.ask, token)
            status, _ = approval("resume")
            result = choice.result()
        self.assertEqual(self.ok()["revision"], snap["revision"] + 1)
        self.assertEqual(status == 200, "refused" in result)
        self.assertEqual(status == 404, "confirmed revoke" in result)

    def test_bootstrap_assignment(self):
        clients = self.p.clients
        swapped = {"publisher": clients["recipient"], "recipient": clients["publisher"]}
        before = self.ok()
        for replacements in (swapped, {"publisher": clients["editor"]}):
            with patch.dict(clients, replacements):
                with self.assertRaises(ValueError):
                    self.transport.Provision(self.p, "East", "Path")
        with patch.object(self.p, "control_port", self.p.port):
            with self.assertRaises(ValueError):
                self.transport.Provision(self.p, "East", "Path")
        self.assertEqual(self.ok(), before)
        self.assertEqual(len(self.ok("auditor", "audit")), 2)

    def test_both_long_aliases(self):
        tenant, route = "T"*24, "R"*24
        provision = self.transport.Provision(self.p, tenant, route)
        clients = [self.client(side, provision) for side in ("source", "destination")]
        for phase in ("disabled", "draft"):
            if phase == "draft":
                self.draft()
            for client, side in zip(clients, ("source", "destination")):
                self.assertIn(f"Tenant {tenant} Route {route} {side}", client.ask("review"))

    def test_local_reply_loss(self):
        self.ok("approver", "publish", self.grant_both())
        c = self.client()
        token = self.prompt(c, "revoke")
        original = self.transport.send

        def drop(fd, data):
            if data == b"confirmed revoke":
                raise BrokenPipeError
            original(fd, data)

        with patch.object(self.transport, "send", side_effect=drop):
            outcome = c.ask(token)
        self.assertIn("unknown", outcome)
        self.assertIn("operator", outcome)
        self.assertEqual(self.ok()["state"], "paused")
        self.assertIn("paused", self.client().ask("review"))
        self.assertEqual(sum(r["operation"] == "revoke" for r in self.ok("auditor", "audit")), 1)

    def test_idle_expiry(self):
        self.ok("approver", "publish", self.grant_both())
        self.a.expires = time.monotonic()+2
        c = self.client()
        token = self.prompt(c, "revoke")
        time.sleep(max(0, self.a.expires-time.monotonic())+.1)
        result = c.ask(token)
        self.assertIn("expired", result)
        self.assertIn("operator", result)
        self.assertEqual(self.ok()["state"], "active")

    def test_bad_encoding_cancels(self):
        before = self.draft()
        c = self.client()
        for invalid in ("\U0001f600"*300, "\ud800", None):
            token = self.prompt(c, "grant")
            self.assertNotIn("confirmed", c.ask(invalid))
            self.assertNotIn("confirmed", c.ask(token))
        self.assertEqual(self.ok(), before)

    def test_close_during_launch(self):
        from threading import Event
        started, release = Event(), Event()
        original = self.transport.Terminal
        created = []

        def start(*args):
            obj = original(*args)
            created.append(obj)
            started.set()
            release.wait(5)
            return obj

        with patch.object(self.transport, "Terminal", side_effect=start), ThreadPoolExecutor(2) as pool:
            future = pool.submit(self.a.launch, "source")
            self.assertTrue(started.wait(4))
            self.a.close()
            release.set()
            try:
                future.result(timeout=5)
            except ValueError:
                pass
            self.addCleanup(created[0].close)
            self.assertTrue(all(p.poll() is not None for p in created[0].processes))

    def test_two_tenant_effects(self):
        other = self.start()
        south = self.transport.Provision(other, "South", "Inlet")
        self.ok("approver", "publish", self.grant_both())
        north = self.ok()
        self.draft(other)
        a, b = self.client("source", south), self.client("destination", south)
        first, second = self.prompt(a, "grant"), self.prompt(b, "grant")
        self.assertIn("confirmed", a.ask(first))
        self.assertIn("refused", b.ask(second))
        self.assertIn("confirmed", b.ask(self.prompt(b, "grant")))
        self.ok("approver", "publish", self.ok(p=other), other)
        self.assertIn("confirmed revoke", b.ask(self.prompt(b, "revoke")))
        self.assertEqual(self.ok(p=other)["state"], "paused")
        self.assertEqual(other.api("publisher", EVENT, other.adapter.event())[0], 404)
        self.assertEqual(self.ok(), north)
        self.assertEqual(self.p.api("publisher", EVENT, self.p.adapter.event())[0], 202)
        self.assertEqual((self.p.adapter.dispatches, other.adapter.dispatches), (1, 0))
        for p, count in ((self.p, 0), (other, 1)):
            rows = self.ok("auditor", "audit", p=p)
            self.assertEqual(sum(r["operation"] == "revoke" for r in rows), count)
            self.assertEqual(sum(r["operation"] == "grant" and r["outcome"] == "denied"
                                 for r in rows), count)


    def test_late_complete_response(self):
        class Late:
            def settimeout(self, _):
                pass

            def recv(self, _):
                return next(chunks)

        chunks = iter((b"{}", b""))
        peer = Late()
        with patch.object(self.transport.time, "monotonic", side_effect=[1, 2, 6]):
            with self.assertRaises(TimeoutError):
                self.transport.receive(peer, 5)

    def test_terminal_journal_refusal(self):
        self.ok("approver", "publish", self.grant_both())
        c = self.client()
        token = self.prompt(c, "revoke")
        count = len(self.ok("auditor", "audit")) + 1
        for _ in range(63-count):
            self.ok()
        answer = c.ask(token)
        self.assertIn("refused", answer)
        self.assertIn("operator", answer)
        last = self.ok("auditor", "audit")[-1]
        self.assertEqual((last["operation"], last["outcome"]), ("revoke", "denied"))

    def test_kernel_denies_side_channels(self):
        import subprocess
        probe = """
import socket,os,sys
sys.path.insert(0,"/tmp/subject")
from client import confine
confine()
for probe in [lambda: open('/etc/hosts'), lambda: socket.socket(),
              lambda: open('/proc/1/environ'), lambda: os.kill(os.getpid(),0)]:
    try:
        probe()
    except PermissionError:
        continue
    sys.exit(1)
"""
        result = subprocess.run([sys.executable, "-IB", "-c", probe], capture_output=True,
                                env={}, timeout=3)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout + result.stderr, b"")

    def test_transport_diagnostic_is_fatal(self):
        c = self.client()
        initial = self.draft()
        token = self.prompt(c, "grant")
        c.processes[1].kill()
        c.processes[1].wait(timeout=2)
        self.assertIn("unknown", c.ask(token))
        self.assertEqual(self.ok(), initial)
        c.close()
        self.assertTrue(all(p.poll() is not None for p in c.processes))


    def test_superseded_observations(self):
        draft = self.draft()
        c = self.client()
        self.assertIn(draft["digest"], c.ask("review"))
        conflict = dict(draft, digest="c"*64)
        for old in (conflict, draft):
            with patch.object(self.transport, "exchange", return_value=(200, json.dumps(old).encode())):
                self.assertNotIn("revision=", c.ask("review"))
                self.assertNotIn("confirm ", c.ask("grant"))
            if old is conflict:
                self.assertIn("confirmed grant", c.ask(self.prompt(c, "grant")))
        self.assertTrue(self.ok()["source"])

    def test_quit_with_pending_selection(self):
        snap = self.draft()
        c = self.client()
        self.prompt(c, "grant")
        self.assertIn("closed", c.ask("quit"))
        self.assertTrue(all(p.poll() is not None for p in c.processes))
        self.assertEqual(self.ok(), snap)

    def test_failed_start_closes_channels(self):
        started = time.monotonic()
        with patch.object(self.transport, "child", side_effect=OSError):
            with self.assertRaises(OSError):
                self.a.launch("source")
        self.assertLess(time.monotonic()-started, 2)

    def test_release_closed_handle(self):
        import gc
        import weakref
        c = self.a.launch("source")
        ref = weakref.ref(c)
        c.close()
        del c
        gc.collect()
        self.assertIsNone(ref())


    def test_lost_reply_with_diagnostic(self):
        from contextlib import redirect_stderr
        from io import BytesIO, StringIO
        self.ok("approver", "publish", self.grant_both())
        c = self.client()
        token = self.prompt(c, "revoke")
        original = self.transport.send
        sink = StringIO()

        def interrupt(fd, data):
            if data == b"confirmed revoke":
                raise BrokenPipeError
            original(fd, data)

        error_pipe = c.processes[1].stderr
        with error_pipe, patch.object(c.processes[1], "stderr", BytesIO(b"PRIVATE_MARKER")), \
                patch.object(self.transport, "send", side_effect=interrupt), redirect_stderr(sink):
            answer = c.ask(token)
        self.assertIn("unknown", answer)
        self.assertIn("operator", answer)
        self.assertTrue(sink.getvalue())
        self.assertNotIn("PRIVATE_MARKER", sink.getvalue() + answer)
        self.assertEqual(self.ok()["state"], "paused")

    def test_diagnostic_output_is_rejected(self):
        import subprocess
        child = subprocess.Popen([sys.executable, "-IB", "-c",
                                 "import sys;sys.stderr.write('PRIVATE_MARKER')"],
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE, env={})
        with self.assertRaisesRegex(RuntimeError, "^participant diagnostics$"):
            self.transport.stop(child)
        self.assertEqual(child.returncode, 0)


class Results(unittest.TestResult):
    """Keep exception strings, secrets and response contents out of output."""
    def __init__(self):
        super().__init__()
        self.passed = []

    def addSuccess(self, test):
        super().addSuccess(test)
        self.passed.append(test.id().rsplit(".", 1)[-1])

    def _exc_info_to_string(self, err, test):
        tb = err[2]
        frames = []
        while tb:
            path = Path(tb.tb_frame.f_code.co_filename)
            if path.parent == HERE:
                frames.append(f"{path.name}@{tb.tb_lineno}")
            tb = tb.tb_next
        return " ".join([test.id().rsplit(".", 1)[-1], err[0].__name__, *frames])


if __name__ == "__main__":
    result = Results()
    unittest.defaultTestLoader.loadTestsFromTestCase(Participant).run(result)
    if not result.wasSuccessful() or result.skipped:
        for _, detail in result.errors + result.failures:
            print(detail)
        sys.exit(1)
    print(" ".join(sorted(result.passed)))
