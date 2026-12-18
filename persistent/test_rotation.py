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
        with self.assertRaises(ValueError):
            self.chain.acquire(1, self.fresh())
        self.chain.acquire(0, self.fresh())
        for n in (0, 1):
            with self.assertRaises(ValueError):
                self.chain.acquire(n, self.fresh())

    def test_armed_or_reused_peer_denied(self):
        for k,v in (("running",True),("waiting",True),("workers",["old"]),
                    ("pending","unresolved"),("tasks",[1]),("attestor",b"p")):
            p = self.fresh()
            setattr(p,k,v)
            with self.assertRaises(ValueError):
                self.r.Turnover(self.day).acquire(0,p)

    def test_no_advance_on_missing_removal(self):
        self.chain.acquire(0, self.fresh())
        for receipt in (False, 1, None):
            with self.assertRaises(ValueError):
                self.chain.release(0, receipt)
        with self.assertRaises(ValueError):
            self.chain.acquire(1, self.fresh())

    def test_incomplete_or_unfenced_peer_cannot_close(self):
        p = self.fresh()
        self.chain.acquire(0,p)
        for name,value in (("running",True),("pending","late"),("waiting",True),
                           ("workers",["w"]),("point","unknown")):
            setattr(p,name,value)
            with self.assertRaises(ValueError):
                self.chain.reconcile(0,p,[])
        with self.assertRaises(ValueError):
            self.chain.release(0, True)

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

    def test_report_cannot_import_passes(self):
        with self.assertRaises((TypeError,ValueError)):
            self.r.qualify({"trial":True,"drills":True,"closed":True})


if __name__ == "__main__":
    unittest.main()
