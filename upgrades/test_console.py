"""Constrain the trusted operator pipe and all packaged components."""
from io import BytesIO
from pathlib import Path

from cases import Pair, SOURCE, seal, module


class Console(Pair):
    def setUp(self):
        super().setUp()
        self.console = module(self, "trusted")
        self.control = module(self, "console13")
        self.stream = self.control.packet("advance", (b"base", self.proof),
                                          (b"delta", self.proof), {}, {"private": 1}, {}, {}, {})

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
            with self.assertRaises(seal.Refusal):
                self.console.receive(BytesIO(data))

    def test_signed_code_only(self):
        self.assertTrue({"coordinator.py", "compatibility.py", "migration.py", "rollback.py",
                         "progress.py"} <= self.console.UPGRADE)
        self.assertFalse(any("test" in name for name in self.console.UPGRADE))
        self.assertLessEqual(self.console.UPGRADE, self.release.MEMBERS)
        self.assertTrue({"install.py", "configuration.py", "service.py"} <= self.console.ORIGINAL)
        self.assertLessEqual(self.console.ORIGINAL, seal.FILES)

    def test_prerequisites_and_no_credential_output(self):
        guide = Path(__file__).with_name("operator.md").read_text()
        for word in ("0.12.0", "0.13.0", "checkpoint", "return-intent", "coordinated",
                     "private", "240", "64", "paused", "generation", "escalate"):
            self.assertIn(word, guide)

    def test_plan_before_exec(self):
        with self.assertRaises(seal.Refusal):
            self.console.operate(BytesIO(self.stream))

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
