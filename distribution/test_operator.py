"""Lifecycle review cases for the packaged operator."""
import io
import os
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

import install
import seal
import target


class Operator(unittest.TestCase):
    def test_handoff_failure_reaped(self):
        machine = target.Target.__new__(target.Target)
        for method in ("write", "flush"):
            child = MagicMock()
            getattr(child.stdin, method).side_effect = BrokenPipeError
            with self.subTest(method=method), patch.object(machine, "packet", return_value=b"packet"), \
                    patch.object(machine, "argv", return_value=[]), \
                    patch.object(target.sp, "Popen", return_value=child):
                with self.assertRaises(BrokenPipeError):
                    machine.start()
                child.wait.assert_called()
                child.stdin.close.assert_called()
                child.stdout.close.assert_called()

    def test_partial_frame_deadline(self):
        first, second = os.pipe()
        with os.fdopen(first, "rb") as source, os.fdopen(second, "wb") as output:
            output.write(b"{")
            output.flush()
            peer = SimpleNamespace(stdout=source)
            with patch.object(target.select, "select", side_effect=[([source], [], []), ([], [], [])]), \
                    patch.object(source, "readline", side_effect=AssertionError("blocking read")), \
                    self.assertRaisesRegex(AssertionError, "deadline"):
                target.read(peer)

    def test_milestone_distinct_from_completion(self):
        stream = SimpleNamespace(buffer=io.BytesIO(b"continue\n"))
        with patch.object(install.sys, "stdin", stream), patch.object(seal, "emit") as emit:
            install.acknowledge("installed")
            install.report("installed")
        prompt, final = [call.args[0] for call in emit.call_args_list]
        self.assertIs(prompt.get("continue"), True)
        self.assertNotIn("continue", final)
        self.assertEqual(prompt["state"], final["state"])

    def test_volatile_recovery_boundary(self):
        guide = Path(__file__).with_name("operator.md").read_text()
        self.assertNotIn("If power is lost", guide)
        self.assertIn("surviving target", guide)
