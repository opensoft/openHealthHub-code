"""Drive the actual administration UI, both participant terminals and the Rust service."""
import json
from pathlib import Path
import re
import secrets
import subprocess
import time
import sys
import unittest

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE/"participant"), str(HERE)]
import controller
from screen_cases import InstalledScreen
from test_activation import Activation
from test_delivery import Delivery
from test_review import Review
from test_withdrawal import Withdrawal
from handoff import DeliveryAdapter, Exchange
from test_exchange import uid
from transport import AssignedPilot, Provision


def rpc(**fields):
    controller.emit(fields)
    return json.loads(sys.stdin.readline())


def select(sql, timeout=1):
    return subprocess.check_output(["psql", "-X", "-h", "/tmp/socket", "-d", "postgres",
                                    "-v", "ON_ERROR_STOP=1", "-Atc", sql],
                                   text=True, timeout=timeout).strip()


def schemas(timeout=1):
    rows = select("SELECT nspname FROM pg_namespace n WHERE nspname ~ '^pilot_[0-9a-f]{32}$'"
                  " AND (SELECT count(*) FROM pg_class WHERE relnamespace=n.oid AND relkind='r'"
                  " AND relname IN ('hub','peers','witness'))=3", timeout=timeout)
    names = set(rows.splitlines())
    if any(not re.fullmatch("pilot_[0-9a-f]{32}", name) for name in names):
        raise RuntimeError("unexpected ledger")
    return names


def new_schema(before, limit=5):
    end = time.monotonic()+limit
    while time.monotonic() < end:
        remaining = end-time.monotonic()
        if remaining <= 0:
            break
        created = schemas(min(1, remaining)) - before
        if time.monotonic() >= end:
            break
        if len(created) > 1:
            raise RuntimeError("ambiguous ledger")
        if created:
            return created.pop()
        time.sleep(0.025)
    raise TimeoutError("missing isolated ledger")


class Adapter(DeliveryAdapter):
    def rpc(self, **data):
        return rpc(**data)

    def probe(self):
        # Negative controls only. A probe has no committed chart event.
        ref = uid()
        return dict(self.binding, encounter_ref=ref, source_event_id=uid(),
                    message_id=uid(), delivery_id=uid(),
                    change={"type": "final", "targets": [{"kind": "Encounter", "ref": ref, "version": 1}]})


class Installed(Activation, Delivery, Review, Withdrawal, Exchange, unittest.TestCase):
    ui = InstalledScreen.ui
    screen = InstalledScreen.screen
    login = InstalledScreen.login
    denied = InstalledScreen.denied
    observe = InstalledScreen.observe

    def start(self, binding):
        service = AssignedPilot(Adapter(binding))
        service.autopublish = False
        before = schemas()
        self.enterContext(service)
        service.schema = new_schema(before)
        return service

    def setUp(self):
        self.c = c = self.controller
        self.bindings = bindings = rpc(bindings=self._testMethodName)
        self.p, self.q = (self.start(binding) for binding in bindings[:2])
        self.assertNotEqual(self.p.schema, self.q.schema)
        self.b = self.p.adapter
        self.assigned = Provision(self.p, "North", "Harbor")
        self.addCleanup(self.assigned.close)
        c.channels = {}
        c.fault = None
        c.forwarded = 0
        users = {}
        for n, role in enumerate(("editor", "approver", "operator", "auditor", "editor")):
            pilot = self.q if n == 4 else self.p
            key = secrets.token_hex(32)
            account = f"user{n}@example.invalid"
            c.channels[key] = pilot, role, account
            users[account] = {"user": account, "role": role, "key": key, "port": c.server.server_port,
                                  "tenant_id": pilot.adapter.binding["tenant_id"],
                                  "route_id": pilot.adapter.binding["route_id"]}
        c.site("reset", users=users)
        self.ui("reset")

    def decide(self, side, action):
        before = self.observe()
        with self.assigned.launch(side) as terminal:
            review = terminal.ask("review")
            self.assertIn(f"revision={before['revision']} {before['digest']}", review)
            self.assertIn(" "+side+" | ", review)
            challenge = re.search(r"confirm [a-f0-9]{12}\Z", terminal.ask(action))
            self.assertIsNotNone(challenge)
            self.assertEqual(terminal.ask(challenge.group()), "confirmed "+action)
        after = self.observe()
        self.assertEqual(after[side], action == "grant")
        return after

    def activate(self):
        self.login(0)
        self.assertEqual(self.screen("review", 0), self.observe())
        self.assertEqual(self.screen("draft", 0), self.observe())
        self.decide("source", "grant")
        self.decide("destination", "grant")
        self.login(1)
        self.assertEqual(self.screen("review", 1), self.observe())
        self.assertEqual(self.screen("publish", 1), self.observe())
        self.assertEqual(self.observe()["state"], "active")

    def journal(self, pilot=None):
        schema = (pilot or self.p).schema
        result = select(f"SELECT (SELECT count(*) FROM {schema}.hub WHERE kind='outbox'),"
                        f"(SELECT count(*) FROM {schema}.peers WHERE kind='effect')", timeout=0.6)
        if not re.fullmatch(r"\d+\|\d+", result, re.ASCII):
            raise ValueError("invalid ledger snapshot")
        return tuple(map(int, result.split("|")))

    def rows(self):
        # Single read-only statement. No row values leave the private observer.
        schema = self.p.schema
        sql = " UNION ALL ".join(
            f"SELECT '{table}',kind,encode(sha256(slot || body),'hex') FROM {schema}.{table}"
            for table in ("hub", "peers", "witness"))
        return {tuple(line.split("|")) for line in select(sql).splitlines()}


def verify_roster(all_cases, selected):
    discovered = unittest.TestLoader().getTestCaseNames(Installed)
    if sorted(all_cases) != sorted(discovered):
        raise ValueError("incomplete installed roster")
    if not selected or len(selected) != len(set(selected)) or not set(selected) <= set(discovered):
        raise ValueError("unrecognized case")


if __name__ == "__main__":
    roster, selected = json.loads((HERE/"cases.json").read_text())
    verify_roster(roster, selected)
    loader = unittest.defaultTestLoader
    loader.testNamePatterns = ["*."+name for name in selected]
    controller.main(Installed)
