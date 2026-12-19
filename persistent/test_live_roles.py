"""No live identities, grants, presence signals or elapsed credit in this suite."""
from contextlib import ExitStack
import importlib.util
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from persistent import qualification as q
from persistent.synthetic import Signer, fresh, canonical


class LiveTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(importlib.util.find_spec("persistent.live_roles"))
        from persistent import live_roles
        self.api = live_roles
        stack = self.enterContext(ExitStack())
        self.humans = {r: Signer(stack) for r in ("operator", "presence", "coordinator")}
        self.keys = [{r: Signer(stack) for r in q.roles(i == 0)} for i in range(3)]
        self.keys[0].update({r: self.humans[r] for r in ("operator", "presence")})
        self.now = q.utc_ms()
        self.start = self.now + 60000
        self.schedule = q.plan(fresh(), self.start, 0,
                               [{r: k.public for r, k in row.items()} for row in self.keys])
        self.binding = live_roles.binding(self.schedule, self.humans["coordinator"].public,
                                          ["e"*40, "a"*40, "b"*40])
        self.proofs = {r: k.sign(live_roles.enrol(self.binding, r)).hex() for r, k in self.humans.items()}
        self.wall = self.enterContext(patch.object(q, "utc_ms", return_value=self.now))
        self.raw = self.enterContext(patch.object(q, "elapsed", return_value=10000))

    def policy(self, slot=0, role="source"):
        return self.api.Policy(slot, role, self.keys[slot][role].public, self.binding, self.proofs)

    def challenge(self, op, slot=0, tick=0, interval=0, row=None):
        return q.Challenge(self.schedule, {"slot": slot, "operation": op, "tick": tick, "interval": interval, "row": row})

    def move(self, age):
        self.wall.return_value = self.start+age
        self.raw.return_value = 70000+age

    def start_holder(self):
        policy = self.policy()
        policy.check(self.challenge("readiness").message("source"))
        self.move(0)
        policy.check(self.challenge("open").message("source"))
        return policy

    def test_no_machine_witness_or_first_operator(self):
        for role in ("operator", "presence", "coordinator"):
            with self.assertRaises(ValueError):
                self.api.Policy(0, role, self.humans[role].public, self.binding, self.proofs)

    def test_three_distinct_human_bindings_required(self):
        for r in self.humans:
            with self.assertRaises(ValueError):
                self.api.verify(self.binding, self.proofs | {r: self.proofs["presence" if r != "presence" else "operator"]})
        with self.assertRaises(ValueError):
            self.api.verify(self.binding | {"start": self.start+1}, self.proofs)
        with self.assertRaises(ValueError):
            self.api.verify(self.binding | {"heads": ["1"*40]*3}, self.proofs)

    def test_enrolment_is_neither_open_nor_permission_for_another_role(self):
        policy = self.policy()
        policy.check(self.challenge("readiness").message("source"))
        message = self.challenge("open").message("source")
        with self.assertRaises(ValueError):
            policy.check(message)
        with self.assertRaises(ValueError):
            self.api.Policy(0, "approver", self.keys[0]["destination"].public, self.binding, self.proofs)

    def test_wrong_scope_nonce_or_clock_is_terminal(self):
        policy = self.start_holder()
        msg = self.challenge("pulse", row=q.status(0, 0, False)).message("source")
        mismatched = msg.replace(self.schedule.scope.encode(), fresh().encode())
        with self.assertRaises(ValueError):
            policy.check(mismatched)
        with self.assertRaises(ValueError):
            policy.check(msg)

    def test_duplicate_pulse_and_missing_cohort_fail(self):
        policy = self.start_holder()
        msg = self.challenge("pulse", row=q.status(0, 0, False)).message("source")
        policy.check(msg)
        with self.assertRaises(ValueError):
            policy.check(msg)
        status = q.status(0, 0, True)
        with self.assertRaises(ValueError):
            self.api.payload("pulse", 0, 60, 0, status)

    def test_missed_time_cannot_be_replayed(self):
        policy = self.start_holder()
        self.move(q.PERIOD)
        message = self.challenge("pulse", row=q.status(0, 0, False)).message("source")
        with self.assertRaises(ValueError):
            policy.check(message)

    def test_observer_rejects_unverified_outcomes(self):
        row = {"commits": 1, "receipts": 1, "reads": 1, "direct": 1, "backlog": 0, "refused": 0, "latency_ms": 200, "peak_bytes": 60,
                   "removed": True, "fenced": True}
        cap = {"commits": 1, "refused": 0, "decision_limit": 64, "peak_decisions": 6, "peak_commits_per_second": 1,
                   "peak_backlog": 1, "service_ms": 15}
        self.api.payload("measure", 0, 1, 1, {"outcome": row, "capacity": cap})
        for k in row:
            with self.assertRaises(ValueError):
                self.api.payload("measure", 0, 1, 1, {"outcome": row | {k: False}, "capacity": cap})
        with self.assertRaises(ValueError):
            self.api.payload("measure", 0, 1, 1, {"outcome": row, "capacity": cap | {"peak_decisions": 65}})

    def test_successor_refuses_clock_alone(self):
        policy = self.policy(1, "operator")
        policy.check(self.challenge("readiness", 1).message("operator"))
        self.move(q.WINDOW)
        message = self.challenge("open", 1, 5760, 96).message("operator")
        with self.assertRaises(ValueError):
            policy.check(message)

    def test_handoff_requires_each_outgoing_signature(self):
        msg = self.challenge("close", 0, 5760, 96)
        proof = {r: k.sign(msg.message(r)).hex() for r, k in self.keys[0].items()}
        holder = self.policy(1, "operator")
        holder.check(self.challenge("readiness", 1).message("operator"))
        self.move(q.WINDOW)
        holder.turnover(msg.body, proof)
        holder.check(self.challenge("open", 1, 5760, 96).message("operator"))
        with self.assertRaises(ValueError):
            self.api.closure(self.schedule, 1, msg.body, proof | {"presence": proof["operator"]})

    def test_twenty_isolated_endpoints_with_no_human_substitution(self):
        with self.api.Fleet() as fleet:
            self.assertEqual(len({p.pid for p in fleet.children}), 20)
            self.assertEqual([len(group) for group in fleet.streams], [6, 7, 7])
            self.assertFalse({"operator", "presence"} & fleet.keys[0].keys())
            self.assertEqual(len({k for group in fleet.keys for k in group.values()}), 20)
            for pipes, keys in zip(fleet.streams, fleet.keys, strict=True):
                q.Channels(keys, pipes)
        self.assertTrue(all(p.poll() is not None for p in fleet.children))


if __name__ == "__main__":
    unittest.main()
