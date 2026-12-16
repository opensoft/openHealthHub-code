"""The unified local gate must execute each acceptance group on the same bytes."""
from contextlib import redirect_stdout
from io import StringIO
import unittest
from unittest.mock import patch

from test_release import require_module


class Qualification(unittest.TestCase):
    def setUp(self):
        self.entry = require_module(self, "qualify_release")

    def test_complete(self):
        values = []
        bundle = (b"archive", {}, b"bootstrap")

        def observed(name):
            def verify(subject, *_):
                self.assertIs(subject, bundle)
                values.append(name)
            return verify

        stream = StringIO()
        with redirect_stdout(stream), patch.object(self.entry, "inspect_release", observed("inventory")), \
                patch.object(self.entry, "install_app", observed("app")), \
                patch.object(self.entry, "fresh", observed("fresh")), \
                patch.object(self.entry, "populated", observed("populated")), \
                patch.object(self.entry, "recovery", observed("recovery")), \
                patch.object(self.entry, "conflicts", observed("conflicts")):
            self.entry.accept(bundle, None)
        self.assertEqual(stream.getvalue(), "")
        self.assertEqual(values, ["inventory", "app", "fresh", "populated", "recovery", "conflicts"])

    def test_no_partial_success(self):
        with patch.object(self.entry, "inspect_release", side_effect=ValueError), \
                patch.object(self.entry, "install_app") as install, self.assertRaises(ValueError):
            self.entry.accept((b"archive", {}, b"bootstrap"), None)
        install.assert_not_called()

    def test_licensed_inputs(self):
        self.assertTrue(callable(getattr(self.entry, "install_app", None)))
        self.assertTrue(callable(getattr(self.entry, "inspect_release", None)))
        self.assertIn("wheel", self.entry.seal.INPUTS)
        self.assertIn("pip", self.entry.seal.INPUTS)
        self.assertEqual(self.entry.seal.INPUTS["wheel"], "0.48.0")
        self.assertEqual(self.entry.seal.INPUTS["pip"], "26.3")
