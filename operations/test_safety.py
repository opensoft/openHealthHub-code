"""A controller failure cannot substitute an observation or grant permission."""
from contextlib import contextmanager
import io
import sys
import unittest
from unittest.mock import MagicMock, patch

import broker
import intake
import monitor
import procedures
import rehearsal14
from samples import reading


class Safety(unittest.TestCase):
    def test_no_service_status_without_live_dependencies(self):
        state = MagicMock(return_value={"jobs": 0, "held": 0, "receipts": 0, "path": "hub"})
        for active, available in ((None, False), ("expected", False)):
            machine = MagicMock()
            machine.view.return_value = [active, available]
            data = monitor.observe(machine, "expected", True, state, published=True,
                                   rejected=0, commitments=0, expiry=0, now=10)
            self.assertEqual(data["route"], "unknown")
            for key in ("authorized", "queued", "held", "uncertain", "expired", "progress"):
                self.assertIsNone(data[key])
            state.assert_not_called()
            cause = procedures.diagnose(data | {"age": 0, "stale": False})
            self.assertEqual(cause, "storage" if active else "service")

    def test_unavailable_dependency_cannot_report_idle_as_current(self):
        for alive in (True, False):
            prior = reading(alive=alive, storage=False) | {"age": 0, "stale": False}
            with self.assertRaises(ValueError):
                procedures.diagnose(prior)

    def test_loss_of_receiver_fences_via_control_only(self):
        host = broker.Broker.__new__(broker.Broker)
        host.path = MagicMock()
        host.path.preserved.return_value = ({}, {"evidence": "fixed"})
        host.path.call.return_value = {"path": "paused", "result": "ok"}
        host.path.status.return_value = {"path": "paused"}
        host.cause = "authority"
        host.disturb = MagicMock()
        host.measure = MagicMock(side_effect=AssertionError("no data plane"))
        with patch("stations.watch", side_effect=RuntimeError):
            with self.assertRaises(RuntimeError):
                host.watch()
        host.path.call.assert_called_once_with("operator", "pause")
        host.path.status.assert_called_once()
        host.measure.assert_not_called()

    def test_noncanonical_input_never_starts_rehearsal(self):
        for raw in (b'{"key":0,"key":1}', b'{} ', b'{}'+b' '*2047+b'{}'):
            with patch.object(sys, "argv", ["intake.py", "/peers"]), patch("intake.os.umask"), \
                 patch("intake.launch", return_value={}) as launch, \
                 patch.object(sys, "stdin", io.TextIOWrapper(io.BytesIO(raw))):
                with self.assertRaises(SystemExit):
                    intake.main()
                launch.assert_not_called()

    def test_failed_disposal_has_only_a_bounded_incident(self):
        @contextmanager
        def failed_exit():
            yield
            raise RuntimeError("sensitive-clinical-marker")
        self.assertTrue(hasattr(rehearsal14, "checked_resource"))
        context = rehearsal14.checked_resource(failed_exit())
        def exercise():
            with context:
                pass
        with self.assertRaises(intake.CleanupHeld) as err:
            exercise()
        self.assertEqual(str(err.exception), "cleanup")


    def test_cleanup_failure_wins_over_failed_emergency_control(self):
        host = broker.Broker.__new__(broker.Broker)
        host.cause = "storage"
        host.disturb = MagicMock()
        host.path = MagicMock()
        host.path.preserved.return_value = ({}, {"evidence": "fixed"})
        host.path.call.side_effect = OSError("second error")
        with patch("stations.watch", side_effect=intake.CleanupHeld):
            with self.assertRaises(intake.CleanupHeld):
                host.watch()
        host.path.call.assert_called_once_with("operator", "pause")

    def test_cleanup_failure_wins_over_failed_stop(self):
        self.assertTrue(hasattr(rehearsal14, "stopping"))
        path = MagicMock()
        path.stop.side_effect = RuntimeError("unavailable")
        def exercise():
            with rehearsal14.stopping(path):
                raise intake.CleanupHeld()
        with self.assertRaises(intake.CleanupHeld):
            exercise()
        path.stop.assert_called_once()
