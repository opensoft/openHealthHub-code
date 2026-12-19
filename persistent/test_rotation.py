"""Deliberately incomplete handbacks must stop the whole timeline."""
from pathlib import Path
from types import SimpleNamespace
import sys
import unittest
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_simulation import component


class Rotation(unittest.TestCase):
    def setUp(self):
        self.r = component(self, "rotation")
        self.day = self.r.Schedule("simulation")
        self.chain = self.r.Turnover(self.day)
        self.fresh = lambda: SimpleNamespace(running=False, pending=None, waiting=False,
            tasks=[], workers=[], point=None, signer=SimpleNamespace(public=b"p"),
            attestor=b"a", bindings=[{"link_id":str(i)} for i in range(3)])

    def test_one_clock_and_exact_load(self):
        self.assertEqual((self.chain.size, self.chain.sets), (24, 12))
        trial = self.r.Turnover(self.r.Schedule("trial"))
        self.assertEqual((trial.size, trial.sets), (6, 2))
        self.assertEqual([i*self.chain.size//2 for i in range(12)], list(range(0,144,12)))

    def test_cannot_skip_or_overlap_sets(self):
        peer = self.fresh()
        with self.assertRaises(ValueError):
            self.chain.acquire(1, peer)
        self.chain.acquire(0, self.fresh())
        for n in (0, 1):
            peer = self.fresh()
            with self.assertRaises(ValueError):
                self.chain.acquire(n, peer)

    def test_armed_or_reused_peer_denied(self):
        for k,v in (("running",True),("waiting",True),("workers",["old"]),
                    ("pending","unresolved"),("tasks",[1]),("attestor",b"p")):
            p = self.fresh()
            setattr(p,k,v)
            chain = self.r.Turnover(self.day)
            with self.assertRaises(ValueError):
                chain.acquire(0,p)

    def eligible(self):
        from contextlib import ExitStack
        stack = ExitStack()
        self.addCleanup(stack.close)
        chain, peer = self.r.Turnover(self.day), self.fresh()
        peer.signer = self.r.q.Signer(stack)
        chain.acquire(0, peer)
        peer.fence_generation = chain.size//2
        peer.workers = [f"writer-{i}" for i in range(peer.fence_generation)]
        peer.history, peer.reads, peer.tasks = (list(range(chain.size)) for _ in range(3))
        peer.point, peer.generations = "checkpoint", [13]*peer.fence_generation
        peer.before = [{"accepted": chain.size}]
        peer.ledgers = Mock(return_value=[{"accepted": chain.size}])
        peer.meter = SimpleNamespace(backlog=0)
        return chain, peer, [SimpleNamespace(fenced=i%2 == 1) for i in range(chain.size)]

    def test_no_advance_on_missing_removal(self):
        for receipt in (False, 1, None):
            chain, peer, rows = self.eligible()
            chain.reconcile(0, peer, rows)
            with self.assertRaises(ValueError):
                chain.release(0, receipt)
            self.assertTrue(chain.reconciled)
            self.assertIs(chain.owner, peer)
            self.assertEqual(chain.next, 0)
            peer = self.fresh()
            with self.assertRaises(ValueError):
                chain.acquire(1, peer)
            chain.release(0, True)
            self.assertEqual(chain.next, 1)
            self.assertIsNone(chain.owner)

    def test_incomplete_or_unfenced_peer_cannot_close(self):
        for field in ("running", "pending", "waiting", "workers", "point", "unfenced",
                      "rows", "history", "reads", "tasks", "ledgers", "backlog",
                      "duplicate", "fence_generation"):
            with self.subTest(field=field):
                chain, peer, rows = self.eligible()
                if field == "rows":
                    rows.pop(0)
                elif field == "unfenced":
                    rows[-1].fenced = False
                elif field in ("history", "reads", "tasks", "workers"):
                    getattr(peer, field).pop()
                elif field == "duplicate":
                    peer.workers[-1] = peer.workers[0]
                elif field == "ledgers":
                    peer.ledgers.return_value[0]["accepted"] -= 1
                elif field == "backlog":
                    peer.meter.backlog = 1
                else:
                    setattr(peer, field, {"running": True, "pending": "late", "waiting": True,
                                          "point": None, "fence_generation": 0}[field])
                with self.assertRaises(ValueError):
                    chain.reconcile(0, peer, rows)
                self.assertFalse(chain.reconciled)
                with self.assertRaises(ValueError):
                    chain.release(0, True)

    def test_only_matching_inert_visits_extended(self):
        visits = self.r.Visits(24)
        original = {"uid":"one","encounters":[str(i) for i in range(17)]}
        first,second = visits.expand(original), visits.expand(original)
        self.assertEqual(first,second)
        self.assertEqual(len(set(first["encounters"])),24)
        self.assertEqual(len(original["encounters"]),17)
        self.assertEqual(visits.expand({"action":"stage"}), {"action":"stage"})
        with self.assertRaises(ValueError):
            visits.expand(original | {"encounters":["other"]*17})
        with self.assertRaises(ValueError):
            self.r.Visits(99)

    def test_all_controls_must_confirm_termination(self):
        guard = Mock()
        guard.confirm.side_effect = ValueError
        with self.assertRaises(ValueError):
            self.r.removal(guard)
        guard.close.assert_not_called()
        guard.confirm.side_effect = None
        guard.confirm.return_value = True
        guard.close.return_value = False
        with self.assertRaises(ValueError):
            self.r.removal(guard)

    def test_native_series_length_is_bounded(self):
        peer = object.__new__(self.r.Warm)
        peer.tasks,peer.workers = [], []
        peer.control = SimpleNamespace(size=24)
        self.assertEqual(peer.handle("length"),24)
        for bad in (0,13,25,True):
            peer.control.size = bad
            with self.assertRaises(ValueError):
                peer.handle("length")
        peer.control.size,peer.tasks = 24, ["active"]
        with self.assertRaises(ValueError):
            peer.handle("length")

    def test_turnover_inherits_current_window_without_renewal(self):
        from unittest.mock import patch
        s = SimpleNamespace(bound=20000)
        c = object.__new__(self.r.Segment)
        c.series, c.bound, c.origin = s, 40000, object()
        c.offset, c.plan = 0, self.r.Schedule("trial")
        with patch.object(self.r.Control, "step", return_value={}):
            c.step(4,None,None)
        self.assertEqual(s.bound,40000)
        with patch.object(self.r.Control, "step", return_value={}):
            c.step(5,None,None)
        self.assertEqual(s.bound,40000)

    def test_unverified_simulation_cannot_start(self):
        with self.assertRaises(ValueError):
            self.r.Series(((),{},b"","a"*64),"simulation")

    def test_saturation_measured_from_actual_completions(self):
        self.assertTrue(hasattr(self.r,"measure_load"))
        plan = self.r.Schedule("trial")
        rows = [{"commits": [i*5+j*30 for i in range(6)],"peak": 200+j,
                     "refused": 0,"high": 1} for j in range(2)]
        totals = self.r.measure_load(rows,plan)
        self.assertEqual(totals["peak_commits_per_second"],1)
        self.assertEqual(totals["overlap_upper_bytes"],401)
        rows[0]["commits"][1]=0
        self.assertEqual(self.r.measure_load(rows,plan)["peak_commits_per_second"],2)
        rows[0]["commits"].pop()
        with self.assertRaises(ValueError):
            self.r.measure_load(rows,plan)
        rows[0]["commits"].append(True)
        with self.assertRaises(ValueError):
            self.r.measure_load(rows,plan)

    def test_setup_does_not_compete_with_first_writer_or_handoff(self):
        import threading
        from unittest.mock import patch
        s = SimpleNamespace(opened=[threading.Event()],rows=[],bound=0)
        c = object.__new__(self.r.Segment)
        c.series, c.index, c.bound, c.origin = s, 0, 480000, object()
        c.offset, c.plan = 0, self.day
        c.reader, c.channels = Mock(), Mock()
        c.writer, c.rows = "private", s.rows
        c.inventory = {"fresh"}
        c.live = lambda:True
        s.ready, s.released = [threading.Event()],[threading.Event()]
        s.wait, s.chain, s.trust = Mock(), Mock(), set()
        with patch.object(self.r.Control,"step",return_value={}):
            c.step(0,None,None)
        c.channels.open.assert_called_once()
        c.channels.read.assert_not_called()
        self.assertFalse(s.opened[0].is_set())

    def test_next_install_waits_for_first_fenced_generation(self):
        import threading
        from unittest.mock import patch
        c = object.__new__(self.r.Segment)
        c.series = SimpleNamespace(opened=[threading.Event()],identities=set())
        c.index, c.offset, c.plan, c.rows = 0, 0, self.day, []
        c.refusals, c.high, c.commits = 0,0,[]
        peer = SimpleNamespace(meter=SimpleNamespace(commits={1:1},high=1,refused=0))
        def complete(peer,state):
            c.rows.append(SimpleNamespace(**state))
        with patch.object(self.r.Control,"record",side_effect=complete):
            c.record(peer,{"fenced": False,"identities": ("a",)})
            self.assertFalse(c.series.opened[0].is_set())
            c.record(peer,{"fenced": True,"identities": ("b",)})
            self.assertTrue(c.series.opened[0].is_set())
            with self.assertRaises(ValueError):
                c.record(peer,{"fenced": False,"identities": ("a",)})

    def test_load_samples_must_include_terminal_peak_for_every_subject(self):
        from unittest.mock import patch
        self.assertTrue(hasattr(self.r.Segment,"terminal_peak"))
        c = object.__new__(self.r.Segment)
        c.reader = Mock()
        c.names = [str(i) for i in range(7)]
        c.channels = Mock()
        with patch.object(c.channels,"read",return_value=(120,0,0)) as poll:
            c.terminal_peak()
            self.assertEqual(poll.call_count,7)
            self.assertEqual(c.memory,840)
            c.reader.close.assert_called_once()
        with patch.object(c.channels,"read",return_value=(120,1,0)):
            with self.assertRaises(ValueError):
                c.terminal_peak()

    def test_report_cannot_import_passes(self):
        with self.assertRaises((TypeError,ValueError)):
            self.r.qualify({"trial":True,"drills":True,"closed":True})


if __name__ == "__main__":
    unittest.main()
