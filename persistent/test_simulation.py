"""Negative gates for the synthetic schedule. Fixtures carry no run credit."""
from dataclasses import replace
from importlib import import_module, util
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


def component(case, name):
    case.assertIsNotNone(util.find_spec("persistent."+name), "missing "+name)
    return import_module("persistent."+name)


class Timing(unittest.TestCase):
    def setUp(self):
        self.s = component(self, "simulation")
        self.trial = self.s.Schedule("trial")

    def test_three_exact_shift_bounds(self):
        day = self.s.Schedule("simulation")
        self.assertEqual((day.count, day.window), (288, 480000))
        self.assertEqual([day.bounds(i) for i in (0, 95, 96, 192, 287)],
                         [(0, 5000, 0), (475000, 480000, 0), (480000, 485000, 1),
                          (960000, 965000, 2), (1435000, 1440000, 2)])
        self.assertEqual(day.modeled_seconds(1440000), 86400)
        for bad in (-1, 288, True, 1.0):
            with self.assertRaises(ValueError):
                day.bounds(bad)
        for bad in ("site", "attendance", "endurance", "accelerated", 60):
            with self.assertRaises(ValueError):
                self.s.Schedule(bad)

    def row(self, i, plan=None):
        left, _, slot = (plan or self.trial).bounds(i)
        return self.s.Interval(i, left+2, left+3, left+3900, slot, i//2+1,
                               6 if i < 2 else 7 if i % 2 == 0 else 6,
                               (i % 2) == 1, tuple(str(i*7+j) for j in range(7)),
                               (1, 1, 1, 1, 0))

    def test_twelve_real_intervals_no_credit(self):
        report = self.evaluate()
        self.assertEqual(report["kind"], "trial")
        self.assertEqual(report["modeled_seconds"], 0)
        self.assertEqual(report["least_margin_ms"], 1100)
        self.assertEqual(report["intervals"], 12)
        self.assertEqual(report["handovers"], 2)
        self.assertNotIn("identities", str(report))
        self.assertNotIn("patient", str(report))

    def evaluate(self, rows=None, **changes):
        if rows is None:
            rows = [self.row(i) for i in range(12)]
        proof = {"elapsed_ms": 60000, "removed": True, "closed": True}
        return self.s.summary(self.trial, rows, **(proof | changes))

    def test_missed_reordered_replayed_or_spliced(self):
        rows = [self.row(i) for i in range(12)]
        for seq in (rows[:-1], rows[1:], rows[::-1], rows+rows,
                    rows[:2]+rows[:1]+rows[3:]):
            with self.assertRaises(ValueError):
                self.evaluate(seq)
        schedule = self.s.Schedule("simulation")
        with self.assertRaises(ValueError):
            self.s.summary(schedule, rows, 1440000, True, True)

    def reject(self, **changes):
        rows = [self.row(i) for i in range(12)]
        rows[3] = replace(rows[3], **changes)
        with self.assertRaises(ValueError, msg=str(tuple(changes))):
            self.evaluate(rows)

    def test_real_half_open_deadlines_and_samples(self):
        self.reject(sample=14999)
        self.reject(sample=20000)
        self.reject(start=14999)
        self.reject(finish=20000)
        self.reject(finish=15002)
        self.reject(start=True)

    def test_missing_receipt_read_direct_effect_or_backlog(self):
        for bad in ((0,1,1,1,0), (1,0,1,1,0), (1,1,0,1,0), (1,1,1,0,0),
                    (2,1,1,1,0), (1,1,1,1,1), (1,True,1,1,0)):
            self.reject(counts=bad)

    def test_duplicate_native_ids_or_direct_reuse(self):
        self.reject(identities=self.row(1).identities)
        self.reject(identities=("a", "b", "c", "d", "e", "f", "a"))
        self.reject(identities=("a", "b", "c", "d", "e", "f", ""))

    def test_complete_direct_identity_required_each_interval(self):
        current = self.row(3).identities
        self.assertEqual(len(current), 7)
        self.reject(identities=current[:5])
        for i in (4, 5, 6):
            for value in (current[0], self.row(1).identities[i], self.row(2).identities[2], ""):
                self.reject(identities=current[:i]+(value,)+current[i+1:])

    def test_unsafe_handback_or_wrong_window(self):
        self.reject(slot=1)
        self.reject(fenced=False)
        self.reject(generation=1)
        self.reject(decisions=65)
        rows = [replace(self.row(i), generation=i//4+1, fenced=i%4==3)
                for i in range(12)]
        with self.assertRaises(ValueError):
            self.evaluate(rows)

    def test_no_partial_or_undisposed_run(self):
        for kwargs in ({"elapsed_ms": 59999}, {"closed": False}, {"removed": False}):
            with self.assertRaises(ValueError):
                self.evaluate(**kwargs)

    def test_day_classification_and_writer_cutoff(self):
        day = self.s.Schedule("simulation")
        rows = [self.row(i, day) for i in range(288)]
        report = self.s.summary(day, rows, 1440000, True, True)
        self.assertEqual(report["kind"], "simulation")
        self.assertEqual(report["modeled_seconds"], 86400)
        self.assertEqual(report["measured_ms"], 1440000)
        self.assertFalse(set(report) & {"human", "site", "admitted", "endurance"})
        rows[:12] = [replace(r, generation=1, fenced=r.index == 11) for r in rows[:12]]
        with self.assertRaises(ValueError):
            self.s.summary(day, rows, 1440000, True, True)

    def test_no_clock_scaling_reversal_or_suspend(self):
        for bad in ((500, 30000, 0), (500, 500, 11), (50, 50, 0)):
            clock = self.s.Origin(0, 0, 0)
            self.assertEqual(clock.inspect(100, 100, 0), 100)
            with self.assertRaises(ValueError):
                clock.inspect(*bad)
            with self.assertRaises(ValueError):
                clock.inspect(600, 600, 0)


class Grants(unittest.TestCase):
    def setUp(self):
        self.s = component(self, "simulated_roles")

    def test_no_human_or_shared_controls(self):
        self.assertEqual(set(self.s.ROLES), {"source", "destination", "approver", "operator",
                                            "observer", "stop", "backup"})
        repeated = [dict.fromkeys(self.s.ROLES, b"x"*44)]*3
        with self.assertRaises(ValueError):
            self.s.inventory(repeated)

    def test_distinct_holders_and_withdrawal(self):
        self.withdraw(None)
        for index, role in enumerate(self.s.ROLES):
            with self.subTest(role=role):
                self.withdraw(index)

    def withdraw(self, index):
        with self.s.Holders() as h:
            self.assertEqual(len({p.pid for p in h.children}), 21)
            self.assertEqual(len({key for row in h.keys for key in row.values()}), 21)
            h.arm("e"*64, "f"*64, "trial")
            h.opening(0)
            h.pulse(0, 1)
            self.assertTrue(h.current(0))
            def next_step():
                h.complete("a"*64, False)
            if index is None:
                next_step()
                self.assertEqual(h.index, 1)
            else:
                h.children[index].terminate()
                h.children[index].wait(timeout=3)
                self.assertFalse(h.current(0))
                with self.assertRaises(ValueError):
                    next_step()
                self.assertEqual(h.index, 0)
        self.assertTrue(all(p.poll() is not None for p in h.children))

    def test_premature_handover_and_replay(self):
        with self.s.Holders() as h:
            h.arm("a"*64, "b"*64, "trial")
            h.opening(0)
            h.pulse(0, 1)
            with self.assertRaises(ValueError):
                h.pulse(0, 1)
            self.assertFalse(h.current(0))
        with self.s.Holders() as h:
            h.arm("c"*64, "d"*64, "trial")
            with self.assertRaises(ValueError):
                h.opening(1)

    def test_cross_role_generation_and_scope_substitution(self):
        with self.s.Holders() as h:
            h.arm("a"*64, "b"*64, "trial")
            h.opening(0)
            packet, proofs = h.pulse(0, 1)
            self.assertTrue(h.verify(packet, proofs))
            for k, v in {"candidate": "b"*64, "generation": 2, "slot": 1, "kind": "simulation",
                             "installation": "f"*64, "site": True}.items():
                self.assertFalse(h.verify(packet | {k:v}, proofs))
            self.assertFalse(h.verify(packet, proofs | {"source":proofs["operator"]}))
            self.assertFalse(h.verify(packet, {}))


if __name__ == "__main__":
    unittest.main()
