"""A real clock fault must prevent entry and also stop an in-flight interval."""
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from persistent import trial


class RuntimeClock(unittest.TestCase):
    def test_no_installation_after_guest_utc_reversal(self):
        with patch.object(trial.q, "day_inputs", side_effect=AssertionError("installed")) as enter, \
                patch.object(trial, "elapsed", side_effect=[1, 101, 201]), \
                patch.object(trial, "utc_ms", side_effect=[5000, 5100, 4686]), \
                patch.object(trial, "suspend_gap", return_value=0), \
                patch.object(trial.time, "sleep"), redirect_stdout(StringIO()) as output:
            with self.assertRaisesRegex(ValueError, "^utc-reversal$"):
                trial.trial(None)
        enter.assert_not_called()
        self.assertIn("utc-reversal", output.getvalue())
        self.assertNotIn("4686", output.getvalue())

    def test_clock_loss_between_work_and_response_stops_the_watchdog(self):
        control = trial.Control(Mock(), Mock(), "a"*64, "name")
        control.measuring = True
        control.slot = 0
        control.actors.current.return_value = True
        control.cutoff = lambda:trial.now()+1000
        pending = Mock()
        pending.done.side_effect = [False, False, True]
        with patch.object(trial, "elapsed", side_effect=[10, 110]), \
                patch.object(trial, "utc_ms", side_effect=[1000, 580]), \
                patch.object(trial, "suspend_gap", return_value=0):
            with self.assertRaisesRegex(ValueError, "^utc-reversal$"):
                control.supervise(pending)
        self.assertTrue(control.failed)
        pending.result.assert_not_called()

    def test_expiry_has_a_distinct_bounded_reason(self):
        control = trial.Control(Mock(), Mock(), "a"*64, "name")
        control.measuring = True
        control.actors.current.return_value = True
        control.cutoff = lambda:trial.now()-1
        pending = Mock()
        pending.done.side_effect = [False, True]
        with self.assertRaisesRegex(ValueError, "^interval-expired$"):
            control.supervise(pending)
        self.assertTrue(control.failed)

    def test_withdrawal_has_a_distinct_bounded_reason(self):
        control = trial.Control(Mock(), Mock(), "a"*64, "name")
        control.measuring = True
        control.actors.current.return_value = False
        control.cutoff = lambda:trial.now()+1000
        pending = Mock()
        pending.done.side_effect = [False, True]
        with self.assertRaisesRegex(ValueError, "^authority-lost$"):
            control.supervise(pending)
        self.assertTrue(control.failed)


if __name__ == "__main__":
    unittest.main()
