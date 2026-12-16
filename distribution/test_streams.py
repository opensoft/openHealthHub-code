"""Close both launcher-owned and observer-owned peer pipes after a failed drill."""
import io
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import drill


class Streams(unittest.TestCase):
    def test_aborted_peer_output_closed(self):
        client = SimpleNamespace(stdin=io.BytesIO(), stdout=io.BytesIO())

        def install(group, *args, **kwargs):
            group["peer"] = client
            raise RuntimeError("aborted before preparation")

        def finish(_):
            client.stdin.close()

        with patch.object(drill.seal, "verify", return_value=({}, {"adapters/observer.py": b""})), \
                patch.object(drill, "verify_adapters"), \
                patch.object(drill.sites.launcher, "cleanup", finish), \
                patch.object(drill.sites, "install", install), \
                self.assertRaisesRegex(RuntimeError, "aborted before preparation"):
            drill.acceptance((b"", {}, b""), {}, None)
        self.assertTrue(client.stdin.closed)
        self.assertTrue(client.stdout.closed)
