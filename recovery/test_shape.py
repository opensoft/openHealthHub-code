"""All privileged operations reject unrecognized arguments."""
import unittest
from probe import Service, new_route


class ClosedShape(unittest.TestCase):
    def test_no_parameter_smuggling(self):
        peer = Service(new_route())
        self.addCleanup(peer.close)
        peer.provision()
        for role, operation in (("editor", "draft"), ("auditor", "status"),
                                ("operator", "pause"), ("source", "revoke")):
            with self.subTest(operation=operation):
                peer.denied(role, operation, override=True)
        self.assertEqual(peer.revision, 0)
        peer.activate()
