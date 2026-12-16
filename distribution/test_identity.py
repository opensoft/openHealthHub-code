"""A replacement container may inherit the same numeric namespace identities."""
import unittest
from unittest.mock import patch
import os

import service


class TargetIdentity(unittest.TestCase):
    def test_recycled_namespaces(self):
        self.assertTrue(hasattr(service, "target_identity"), "namespace numbers alone can repeat")
        with patch.object(os, "readlink", return_value="net:[12345]"):
            first = service.target_identity("ohh-" + "f"*32)
            second = service.target_identity("ohh-" + "a"*32)
        self.assertNotEqual(first, second)
        with self.assertRaises(ValueError):
            service.target_identity("localhost")
