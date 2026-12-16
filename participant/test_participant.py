"""Real terminal, independent Rust control and receiver observations."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import re
import sys
import time
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), "/tests"]
from test_administration import command, FIELDS, submit_as
from test_exchange import Boundary, CAPS, EVENT, RECEIPT, READ, proof, request
from pilot import Pilot


class Participant(unittest.TestCase):
    def start(self):
        p = Pilot(Boundary())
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
        return self.choose(c, action)

    def choose(self, c, action):
        msg = c.ask(action)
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

    def test_process_boundaries(self):
        a, b = self.client(), self.client("destination")
        self.assertEqual(len({p.pid for p in [*a.processes, *b.processes]}), 4)
        for proc in [*a.processes, *b.processes]:
            path = Path("/proc") / str(proc.pid)
            status = (path / "status").read_text()
            self.assertIn("NoNewPrivs:\t1", status)
            self.assertRegex(status, r"Seccomp_filters:\s+[2-9]")
            self.assertLessEqual(len(list((path / "fd").iterdir())), 5)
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
