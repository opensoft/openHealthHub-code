"""Regressions for the three findings on the first hosted PR revision."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from cases import Pair, Plans, module, seal


class HostedReview(unittest.TestCase):
    def test_fixture_scope(self):
        for cls, name in ((Pair, "archive"), (Plans, "plan")):
            with self.subTest(method=name):
                self.assertNotIn(name, vars(cls))

    def test_no_filesystem_access_through_a_redirected_path(self):
        source = module(self, "release_pair")
        with tempfile.TemporaryDirectory() as work:
            untrusted = Path(work)
            with patch.object(source, "prior_file", side_effect=AssertionError("unapproved read")):
                with self.assertRaises(seal.Refusal):
                    source.prior(untrusted)
