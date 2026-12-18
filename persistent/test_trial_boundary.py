"""Regressions at an interval boundary. A healthy supervisor alone grants nothing."""
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from persistent import trial, warm


class Boundary(unittest.TestCase):
    def test_accepted_proof_takes_its_time_from_the_real_clock(self):
        peer = object.__new__(warm.Warm)
        peer.running, peer.opened_generation = False, True
        peer.confirm_return({"command":{"op":"resume"}})
        peer.meter.admit(trial.now())
        try:
            peer.meter.accepted("admit")
        except TypeError:
            self.fail("installed acceptance callback needs a clock")
        self.assertEqual((peer.meter.decisions, peer.meter.backlog), (1, 1))
        with self.assertRaises(ValueError):
            peer.meter.accepted("admit")

    def test_no_gap_between_intervals_can_grant_access(self):
        peer = object.__new__(warm.Warm)
        peer.control = trial.Control(Mock(), Mock(), "f"*64, "name")
        self.assertTrue(peer.control.live())
        with patch.object(warm.Peers, "handle", return_value=True) as work:
            for op in ("prepare", "commit", "read", "end", "decide"):
                with self.assertRaises(ValueError):
                    peer.handle(op)
            work.assert_not_called()

    def test_retiring_authority_cannot_act_or_break_terminal_verification(self):
        control = trial.Control(Mock(), Mock(), "f"*64, "name")
        control.measuring = True
        control.retiring = True
        control.slot = 0
        control.actors.current.return_value = False
        control.cutoff = lambda:trial.now()+500
        self.assertFalse(control.live())
        pending = Mock()
        pending.done.side_effect = [False, True]
        pending.result.return_value = "closed"
        try:
            self.assertEqual(control.supervise(pending), "closed")
        except ValueError:
            self.fail("expected child retirement tripped the independent stop")
        self.assertFalse(control.failed)
        control.cutoff = lambda:trial.now()-1
        pending.done.side_effect = [False, True]
        with self.assertRaises(ValueError):
            control.supervise(pending)

    def test_failed_transition_never_permits_followup(self):
        actor = Mock()
        actor.current.return_value = True
        control = trial.Control(Mock(), actor, "f"*64, "name")
        control.measuring = True
        control.cutoff = lambda:trial.now()+250
        control.retiring = True
        self.assertFalse(control.live())

    def test_expired_guard_stops_renewal_while_waiting_for_the_next_step(self):
        control = trial.Control(Mock(), Mock(), "f"*64, "name")
        control.actors.origin = trial.elapsed()-5001
        control.origin = object()
        self.assertFalse(control.live())


if __name__ == "__main__":
    unittest.main()
