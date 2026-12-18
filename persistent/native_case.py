"""Installed 015 assertions. The trusted harness supplies a disposable peer pipe."""
import json
import sys

from synthetic import keys, module
from test_exchange import Writer


def rpc(operation, **fields):
    print(json.dumps(dict(operation=operation, **fields)), flush=True)
    return json.loads(sys.stdin.readline())


class Native(Writer):
    observer = staticmethod(rpc)

    def decisions(self):
        def decide(message):
            self.assertTrue(message.startswith(self.exchange.Session.domain))
            signature = rpc("decide", payload=message[len(self.exchange.Session.domain):].decode())
            return bytes.fromhex(signature) if signature else None
        return bytes.fromhex(rpc("public")), decide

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

    def exercise_interruption(self, lost):
        self.start()
        job = rpc("notification")
        self.ok("admit", item=job)
        steps = []

        def transport(operation, **fields):
            steps.append(operation)
            result = rpc(operation, **fields)
            if operation == "prepare" and not lost:
                self.ok("revoke")
            if operation == "commit" and lost:
                self.assertIs(result, True)
                raise ConnectionError("reply lost")
            return result

        with self.assertRaises(ConnectionError if lost else ValueError):
            self.exchange.deliver(self.api, job, transport)
        self.assertEqual(steps, ["current", "prepare", "current", "commit"])
        self.restart()
        self.assertEqual(self.api.state["settled"], 0)
        self.deny("lease", delivery=job["event"]["delivery_id"])
        self.assertEqual(self.api.state["attempts"], 1)
        self.assertTrue(rpc("held", lost=lost))

    def test_native_lost_reply(self):
        self.exercise_interruption(True)

    def test_native_revoke_during_prepare(self):
        self.exercise_interruption(False)

    def test_native_cold_restore(self):
        self.start()
        job = rpc("notification")
        self.ok("admit", item=job)
        self.assertTrue(self.exchange.deliver(self.api, job, rpc))
        nonce = self.exchange.review(self.api, job, rpc)
        self.ok("pause")
        self.ok("fence")
        point = self.api.recovery_point()
        names = ("checkpoint", "chain", "generation", "settled", "reads", "count", "attempts",
                 "fenced", "paused", "retired", "jobs")
        def snapshot():
            return {key: self.api.state[key] for key in names}
        self.assertTrue(rpc("checkpoint", state=snapshot(), nonce=nonce))
        self.api.stop()
        self.assertTrue(rpc("loss"))
        self.exchange.cold_copy()
        self.api = self.new_channel()
        self.api.recover(point, lambda: rpc("witness"))
        self.deny("lease", delivery=job["event"]["delivery_id"])
        self.deny("check")
        self.assertTrue(rpc("restored", state=snapshot()))
        self.assertTrue(rpc("compare", nonce=nonce))

    def test_native_recovered_reply(self):
        self.start()
        job = rpc("notification")
        self.ok("admit", item=job)
        self.assertTrue(self.exchange.deliver(self.api, job, rpc))
        self.assertEqual(self.api.state["attempts"], 1)
        self.assertEqual(self.api.state["settled"], 1)
        self.restart()
        self.deny("lease", delivery=job["event"]["delivery_id"])
        self.assertTrue(rpc("recovered"))
        nonce = self.exchange.review(self.api, job, rpc)
        self.assertTrue(rpc("compare", nonce=nonce))

    def test_native_explicit_retry(self):
        import time
        self.start()
        job = rpc("notification")
        event = job["event"]
        delivery = event["delivery_id"]
        self.ok("admit", item=job)
        token = self.ok("lease", delivery=delivery)["token"]
        self.assertTrue(rpc("interrupt", event=event, token=token))
        self.restart()
        self.deny("lease", delivery=delivery)
        time.sleep(30.1)
        self.deny("retry", delivery=delivery, token=token, absent=True)
        self.assertTrue(rpc("authorize_retry", event=event, token=token))
        self.ok("retry", delivery=delivery, token=token, absent=True)
        self.deny("lease", delivery=delivery)
        time.sleep(2.05)
        self.assertTrue(self.exchange.deliver(self.api, job, rpc))
        self.assertEqual(self.api.state["attempts"], 2)
        self.assertEqual(self.api.state["settled"], 1)
        nonce = self.exchange.review(self.api, job, rpc)
        self.assertTrue(rpc("compare", nonce=nonce))
