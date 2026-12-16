"""Exercise process shutdown classifications without a live database."""
from pathlib import Path
from types import SimpleNamespace
import subprocess
import unittest
from unittest.mock import MagicMock, patch

import drill
import seal
import service


class Shutdown(unittest.TestCase):
    def supervisor(self, proc):
        process = MagicMock()
        process.__enter__.return_value = proc
        proc.stdout.readline.return_value = b'{"result":"ready"}\n'
        with patch.object(service.subprocess, "Popen", return_value=process), \
                service.service(Path("/synthetic"), SimpleNamespace(boot={}), False):
            self.assertTrue(proc.stdin.flush.called)

    def test_failed_or_killed_before_stop(self):
        for status in (1, -9):
            with self.subTest(status=status), self.assertRaises(seal.Refusal):
                proc = MagicMock()
                proc.wait.return_value = status
                self.supervisor(proc)

    def test_terminated_child_is_not_a_success(self):
        proc = MagicMock()
        proc.wait.side_effect = [subprocess.TimeoutExpired("recovery", 4), -9]
        with self.assertRaises(seal.Refusal):
            self.supervisor(proc)
        proc.kill.assert_called_once()
        self.assertEqual(proc.wait.call_count, 2)

    def test_stalled_client_reaped_before_context_exit(self):
        peer = MagicMock()
        peer.wait.side_effect = [subprocess.TimeoutExpired("operator", 35), -9]
        path = drill.Live([None]*6, {}, None)
        path.hub = peer
        with self.assertRaises(subprocess.TimeoutExpired):
            path.stop()
        peer.kill.assert_called_once()
        self.assertEqual(peer.wait.call_count, 2)
        self.assertIsNone(path.hub)
