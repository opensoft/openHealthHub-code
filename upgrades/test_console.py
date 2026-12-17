"""Constrain the trusted operator pipe and all packaged components."""
from io import BytesIO
from pathlib import Path

from cases import Pair, SOURCE, seal, module


class Console(Pair):
    def setUp(self):
        super().setUp()
        self.console = module(self, "trusted")
        self.control = module(self, "console13")
        self.stream = self.control.packet("advance", ((b"base", self.proof),
                                          (b"delta", self.proof)), ({}, {"private": 1}), {}, {}, {}, "")

    def test_exact_boundaries(self):
        stream = BytesIO(self.stream+b"followup")
        frame, base, change, plan, keys = self.console.receive(stream)
        self.assertEqual((frame["action"], base, change, plan, keys),
                         ("advance", b"base", b"delta", b"{}", b'{"private":1}'))
        self.assertEqual(stream.read(), b"followup")
        self.assertNotIn(b"private", self.stream.split(b"\n")[0])

    def test_input_refusals(self):
        for data in (b"", self.stream[:-1], self.stream.replace(b"advance", b"exec"),
                     b" "+self.stream, b"{"+b"x"*16500+b"}\n", self.stream.replace(b"{", b'{"x":1,', 1)):
            stream = BytesIO(data)
            with self.assertRaises(seal.Refusal):
                self.console.receive(stream)

    def test_signed_code_only(self):
        self.assertLessEqual({"coordinator.py", "compatibility.py", "migration.py", "rollback.py",
                         "progress.py"}, self.console.UPGRADE)
        self.assertFalse(any("test" in name for name in self.console.UPGRADE))
        self.assertLessEqual(self.console.UPGRADE, self.release.MEMBERS)
        self.assertLessEqual({"install.py", "configuration.py", "service.py"}, self.console.ORIGINAL)
        self.assertLessEqual(self.console.ORIGINAL, seal.FILES)

    def test_prerequisites_and_no_credential_output(self):
        guide = Path(__file__).with_name("operator.md").read_text()
        for word in ("0.12.0", "0.13.0", "checkpoint", "return-intent", "coordinated",
                     "private", "240", "64", "paused", "generation", "escalate"):
            self.assertIn(word, guide)

    def test_plan_before_exec(self):
        stream = BytesIO(self.stream)
        with self.assertRaises(seal.Refusal):
            self.console.operate(stream)

    def test_two_real_builds_required(self):
        with self.assertRaises(seal.Refusal):
            self.release.encode(SOURCE, self.files | {"operator.md": b""})

    def test_operator_has_a_bounded_refusal_category(self):
        self.assertTrue(hasattr(self.console, "category"), "no bounded diagnostic")
        for reason in ("generation", "configuration", "adapters", "participant", "peers",
                       "database", "recovery", "progress", "busy", "reconcile"):
            self.assertEqual(self.console.category(seal.Refusal(reason)), reason)
        for error in (RuntimeError("secret"), OSError("missing"), seal.Refusal("secret"),
                      ValueError("generation")):
            self.assertEqual(self.console.category(error), "hold")

    def test_failed_serialization_does_not_spawn(self):
        from unittest.mock import patch
        console = self.control.Console.__new__(self.control.Console)
        console.argv = []
        with patch.object(console, "data", side_effect=TypeError), \
                patch.object(self.control.subprocess, "Popen") as launch:
            with self.assertRaises(TypeError):
                console.open("start", {})
            launch.assert_not_called()

    def test_failed_writer_reaps_a_stuck_operator(self):
        from unittest.mock import patch
        console = self.control.Console.__new__(self.control.Console)
        console.argv = []
        with patch.object(console, "data", return_value=b"test"), \
                patch.object(self.control.subprocess, "Popen") as launch:
            child = launch.return_value
            sending = patch.object(self.control, "send", side_effect=BrokenPipeError)
            sending.start()
            self.addCleanup(sending.stop)
            child.wait.side_effect = [self.control.subprocess.TimeoutExpired("operator", 30), -9]
            with self.assertRaises((OSError, self.control.subprocess.TimeoutExpired)):
                console.open("start", {})
            child.kill.assert_called_once()
            child.stdout.close.assert_called_once()
            self.assertEqual(child.wait.call_count, 2)

    def test_write_has_a_real_deadline(self):
        import os
        self.assertTrue(hasattr(self.control, "send"))
        read, write = os.pipe()
        with os.fdopen(read, "rb"), os.fdopen(write, "wb") as stream:
            message = bytes(1 << 22)
            with self.assertRaises(TimeoutError):
                self.control.send(stream, message, 0.03)

    def test_legacy_frame_cannot_reach_the_operator(self):
        self.assertIn("session.py", self.console.UPGRADE)
        session = module(self, "session")
        raw = {"payload": "body", "signature": "tag", "current": ["", "", ""]}
        keys = b"x"*32
        packet = session.wrap(raw, "ae"*32, 3, keys)
        self.assertEqual(session.unwrap(packet, "ae"*32, 3, keys), raw)
        for value in (raw, packet | {"generation": 1}, packet | {"plan": "da"*32},
                      packet | {"frame": raw | {"payload": "other"}}):
            with self.assertRaises(seal.Refusal):
                session.unwrap(value, "ae"*32, 3, keys)
