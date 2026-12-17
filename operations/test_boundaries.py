"""The controller must not hang on a station or leave a half-published directory."""
from pathlib import Path
import os
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import bundle
import stations


class Boundaries(unittest.TestCase):
    def test_stalled_writer_has_a_deadline(self):
        read, write = os.pipe()
        try:
            os.set_blocking(write, False)
            with self.assertRaises(BlockingIOError):
                while True:
                    os.write(write, b"x"*4096)
            client = SimpleNamespace(stdin=SimpleNamespace(fileno=lambda: write))
            channel = stations.Wire(client)
            with self.assertRaises(TimeoutError):
                channel.send(b"held", seconds=0.05)
        finally:
            os.close(write)
            os.close(read)

    def test_partial_writes_complete_once(self):
        channel = stations.Wire(SimpleNamespace(stdin=SimpleNamespace(fileno=lambda: 5)))
        with patch("stations.os.set_blocking"), patch("stations.select.select", return_value=([], [5], [])), \
             patch("stations.os.write", side_effect=[1, 3]) as written:
            channel.send(b"abc")
        self.assertEqual([bytes(c.args[1]) for c in written.call_args_list], [b"abc\n", b"bc\n"])

    def test_interruption_cannot_occupy_the_final_location(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = "34"*20
            files = {"approval.json": b"receipt", "operations.tar": b"body", "intake.py": b"script"}
            with patch.object(bundle, "private", side_effect=[b"receipt", OSError]):
                with self.assertRaises(OSError):
                    bundle.save(root, source, files)
            self.assertFalse((root/"0.14.0"/source).exists())
            path = bundle.save(root, source, files)
            self.assertEqual((path/"operations.tar").read_bytes(), b"body")
            with self.assertRaises(FileExistsError):
                bundle.save(root, source, files)
