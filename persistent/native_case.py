"""Installed 015 assertions. The trusted harness supplies a disposable peer pipe."""
import json
import sys

from synthetic import keys, module
from test_exchange import Writer


def rpc(operation, **fields):
    print(json.dumps(dict(operation=operation, **fields)), flush=True)
    return json.loads(sys.stdin.readline())


class Native(Writer):
    def setUp(self):
        self.exchange = module(self, "exchange")
        self.assertTrue(hasattr(self.exchange, "deliver") and hasattr(self.exchange, "review"))
        self.keys = keys(self)
        self.binding = rpc("binding")
        self.setup_writer()

    def test_native_commit_and_fresh_review(self):
        self.start()
        job = rpc("notification")
        self.ok("admit", item=job)
        self.ok("fence")
        self.rotate()
        self.restart()
        self.start(key="replacement")
        self.assertTrue(self.exchange.deliver(self.api, job, rpc))
        self.assertEqual(self.api.state["settled"], 1)
        self.restart()
        self.deny("lease", delivery=job["event"]["delivery_id"])
        nonce = self.exchange.review(self.api, job, rpc)
        self.assertTrue(nonce)
        self.assertEqual(self.api.state["reads"], 1)
        self.assertTrue(rpc("compare", nonce=nonce))
