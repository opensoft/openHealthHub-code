"""Installed 015 assertions. The trusted harness supplies a disposable peer pipe."""
import json
import sys

from synthetic import module
from test_exchange import Writer


def rpc(operation, **fields):
    print(json.dumps(dict(operation=operation, **fields)), flush=True)
    return json.loads(sys.stdin.readline())


class ExternalRelease:
    def __init__(self, public):
        self.public = public

    def sign(self, message):
        return bytes.fromhex(rpc("profile_signature", message=message.hex()))


class RemoteRole:
    """Only public keys and scoped detached replies cross the private pipe."""
    def __init__(self, role):
        self.role = role
        self.public = bytes.fromhex(rpc("role_key", role=role))

    def sign(self, message):
        proof = rpc("sign_role", role=self.role, payload=message.hex())
        if not proof:
            raise ValueError("authority withheld")
        return bytes.fromhex(proof)


class Native(Writer):
    observer = staticmethod(rpc)

    def decisions(self):
        def decide(message):
            self.assertTrue(message.startswith(self.exchange.Session.domain))
            signature = rpc("decide", payload=message[len(self.exchange.Session.domain):].decode())
            return bytes.fromhex(signature) if signature else None
        return bytes.fromhex(rpc("public")), decide

    def installed_target(self):
        services = rpc("topology")
        for service, role in (("issuer","issuer"), ("vault","vault"), ("administration","editor"),
                              ("witness","approver"), ("pause","fence"), ("observer","observer")):
            if service not in services:
                services[service] = self.keys[role].resources()
        return dict(self.exchange.profile.TARGET, services=services)

    def setUp(self):
        self.exchange = module(self, "exchange")
        self.assertTrue(hasattr(self.exchange, "deliver") and hasattr(self.exchange, "review"))
        from contextlib import ExitStack
        from custodians import Custodian, HOLDERS
        from synthetic import trial_key
        stack = self.enterContext(ExitStack())
        separate = self._testMethodName == "test_native_failover"
        remote = {*self.exchange.Session.votes, "fence"} if separate else set()
        expected = rpc("profile_approval")
        self.external_approval = self.exchange.profile.Approval(
            bytes.fromhex(expected["signer"]), expected["profile"], expected["guide"])
        self.keys = {role: Custodian(stack, role) for role in sorted(HOLDERS - remote - {"release"})}
        self.keys["release"] = ExternalRelease(self.external_approval.signer)
        self.keys.update(worker=trial_key(stack), replacement=trial_key(stack))
        self.binding = rpc("binding")
        self.replacing = False
        if self._testMethodName == "test_native_failover":
            self.replacing = rpc("phase") == "return"
            for role in (*self.exchange.Session.votes, "fence"):
                self.keys[role] = RemoteRole(role)
        self.setup_writer(initialize=not self.replacing, observe=self.installed_target)

    def snapshot(self):
        names = ("checkpoint", "chain", "generation", "settled", "reads", "count",
                 "attempts", "fenced", "paused", "retired", "jobs", "prior_counts",
                 "deadline", "until", "started")
        return {key: self.api.state[key] for key in names}

    def fenced(self):
        receipts = []
        for action in ("pause", "fence"):
            row = self.ok(action)
            receipts.append([self.api.last_payload, row["accepted"], row["accepted_until"]])
        self.assertTrue(self.api.state["paused"] and self.api.state["fenced"])
        budget = {key: self.api.state[key] for key in ("count", "prior_counts")}
        # Fence stores this generation's count as the first history entry.
        self.assertEqual(budget["prior_counts"][0], budget["count"])
        budget["prior_counts"] = budget["prior_counts"][1:]
        self.assertTrue(rpc("fenced", receipts=receipts, budget=budget))

    def test_native_failover(self):
        if not self.replacing:
            self.stage()
            self.fail("source survived")
        self.restore()

    def stage(self):
        import probe
        from base64 import b64encode
        from hashlib import sha256
        from persistent import recovery
        self.start()
        job = rpc("notification")
        self.ok("admit", item=job)
        self.assertTrue(self.exchange.deliver(self.api, job, rpc))
        nonce = self.exchange.review(self.api, job, rpc)
        self.fenced()
        self.assertTrue(rpc("checkpoint", state=self.snapshot(), nonce=nonce))
        checkpoint, boot, signature = self.api.recovery_point()
        self.api.stop()
        probe.pg("stop")
        raw = recovery.cold_image(probe.DATA)
        for index, start in enumerate(range(0, len(raw), recovery.CHUNK)):
            chunk = b64encode(raw[start:start+recovery.CHUNK]).decode()
            self.assertTrue(rpc("store", index=index, chunk=chunk))
        point = [checkpoint, boot.hex(), signature.hex()]
        self.assertTrue(rpc("seal", point=point, digest=sha256(raw).hexdigest()))
        probe.pg("start")
        self.api.open()
        self.assertEqual(self.api.state["checkpoint"], checkpoint)
        # Interrupt staging of the measured compatible image before promotion.
        binary = self.exchange.WRITER
        with (binary.parent / "candidate.partial").open("xb") as out:
            out.write(binary.read_bytes()[:4096])
        rpc("cut")

    def restore(self):
        import probe
        from base64 import b64decode
        from persistent import recovery
        from unittest.mock import patch
        point, digest, count, nonce, delivery = rpc("recover")
        self.assertTrue(0 < count <= recovery.LIMIT // recovery.CHUNK)
        raw = b"".join(b64decode(rpc("fetch", index=i), validate=True) for i in range(count))
        root = self.exchange.WRITER.parent
        recovery.install_copy(root/"restored", raw, digest)
        probe.pg("stop")
        probe.DATA = root/"restored"
        probe.pg("start")
        checkpoint = rpc("witness")
        self.assertEqual(checkpoint, point[0])
        with (self.work / "witness").open("x") as stream:
            stream.write(checkpoint)
        partial = root/"candidate.partial"
        partial.write_bytes(self.exchange.WRITER.read_bytes()[:4096])
        with patch.object(self.exchange, "WRITER", partial), self.assertRaises(ValueError):
            self.api.open()
        self.assertIsNone(self.api.process)
        self.assertEqual((self.work/"witness").read_text(), checkpoint)
        saved = (checkpoint, bytes.fromhex(point[1]), bytes.fromhex(point[2]))
        self.api.recover(saved, lambda: rpc("witness"))
        with self.api.spawn(False) as other:
            code = other.wait(timeout=5)
        recovery.exclusive(code, probe.sql("SELECT pg_try_advisory_lock(15015)") == "f")
        self.deny("lease", delivery=delivery)
        self.deny("check")
        for _ in range(2):
            self.assertTrue(rpc("await_sample"))
            prior = self.api.state["challenge"]
            self.deny("check")
            keys = ("checkpoint", "generation", "paused", "fenced", "challenge",
                    "observed_at", "request_hash", "observation")
            status = {k: self.api.state[k] for k in keys}
            self.assertTrue(rpc("observe", state=self.snapshot(), status=status, prior=prior,
                                challenge=self.api.state["challenge"]))
        self.assertTrue(rpc("restored", state=self.snapshot()))
        self.start()
        self.assertTrue(self.api.state["paused"])
        self.assertEqual(self.api.state["generation"], 2)
        self.deny("lease", delivery=delivery)
        with self.assertRaises(ValueError):
            self.call("resume")
        self.assertTrue(self.api.state["paused"])
        self.assertTrue(rpc("reversal", state=self.snapshot()))
        self.assertTrue(rpc("handback"))
        self.ok("resume")
        self.assertFalse(self.api.state["paused"])
        self.deny("lease", delivery=delivery)
        self.fenced()
        process = self.api.process
        self.assertEqual(recovery.emergency(self.api, self.keys["fence"].sign), "fenced")
        self.assertIsNotNone(process.poll())
        self.assertEqual(probe.sql("SELECT pg_try_advisory_lock(15015)"), "t")
        self.assertTrue(rpc("compare", nonce=nonce))

    def acknowledge(self):
        state = self.api.state
        self.assertTrue(rpc("accepted", proof=state["accepted"], until=state["accepted_until"]))

    def test_native_trial(self):
        """One real writer process and journal per bounded installed set."""
        from contextlib import ExitStack
        from synthetic import trial_key
        process = self.api.process
        self.ok("pause")
        self.assertTrue(self.api.state["paused"])
        active = None
        count = rpc("length")
        self.assertIn(count, (6,12,24))
        for index in range(count):
            plan = rpc("step", index=index, checkpoint=self.api.state["checkpoint"])
            if plan["new"]:
                if active is not None:
                    self.assertTrue(self.api.state["paused"] and self.api.state["fenced"])
                    previous = active
                    active = trial_key(self.enterContext(ExitStack()))
                    self.rig.change("worker", generation=plan["generation"],
                                    key=active.public.hex())
                    self.api.worker = active
                    # A stale private key cannot even acquire the current delivery duty.
                    with self.assertRaises(ValueError):
                        self.api.authority.require("deliver", "e"*64, previous.sign, actors={})
                else:
                    active = self.api.worker
                self.ok("start", until=plan["until"], worker=active.public[12:].hex())
                self.assertTrue(self.api.state["paused"])
                self.assertEqual(self.api.state["generation"], plan["generation"])
                self.assertTrue(rpc("started", proof=self.api.state["accepted"],
                                    until=self.api.state["accepted_until"]))
                self.ok("resume")
            self.assertFalse(self.api.state["paused"] or self.api.state["fenced"])
            job = rpc("notification")
            self.ok("admit", item=job)
            self.acknowledge()
            self.assertTrue(self.exchange.deliver(self.api, job, rpc))
            self.acknowledge()
            nonce = self.exchange.review(self.api, job, rpc)
            self.assertTrue(nonce)
            for field in ("jobs", "attempts", "reads", "settled"):
                self.assertEqual(self.api.state[field], index+1)
            self.assertTrue(rpc("compare", nonce=nonce))
            if plan["retire"]:
                self.fenced()
                prior = self.api.state["checkpoint"]
                self.deny("check")
                self.assertTrue(self.api.state["fenced"])
                self.assertEqual(self.api.state["checkpoint"], prior)
            self.assertIs(self.api.process, process)
            self.assertIsNone(process.poll())
            self.assertTrue(rpc("done", state=self.snapshot()))
        self.assertTrue(self.api.state["paused"] and self.api.state["fenced"])
        self.assertTrue(rpc("closed"))

    def test_native_measured_set(self):
        self.ok("start", worker=self.keys["worker"].public[12:].hex(), until=rpc("limit"))
        process = self.api.process
        job = rpc("notification")
        self.ok("admit", item=job)
        self.acknowledge()
        self.assertTrue(self.exchange.deliver(self.api, job, rpc))
        self.acknowledge()
        self.assertEqual(self.api.state["settled"], 1)
        nonce = self.exchange.review(self.api, job, rpc)
        self.assertTrue(nonce)
        self.assertEqual(self.api.state["reads"], 1)
        self.fenced()
        self.assertIs(self.api.process, process)
        self.assertIsNone(process.poll())
        self.assertTrue(rpc("compare", nonce=nonce))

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
        self.fenced()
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

    def test_native_historical_withdrawal(self):
        self.start()
        job = rpc("notification")
        self.ok("admit", item=job)
        self.assertTrue(self.exchange.deliver(self.api, job, rpc))
        nonce = self.exchange.review(self.api, job, rpc)
        self.ok("unlink")
        withdrawal = rpc("revoked", nonce=nonce)
        prior = job["event"]["delivery_id"]
        delivery = withdrawal["event"]["delivery_id"]
        self.deny("lease", delivery=delivery)
        self.deny("history", item=withdrawal, prior=prior)
        self.assertTrue(rpc("authorize_prior"))
        self.deny("history", item=withdrawal, prior=delivery)
        self.ok("history", item=withdrawal, prior=prior)
        self.assertTrue(self.exchange.deliver(self.api, withdrawal, rpc))
        self.assertEqual(self.api.state["settled"], 2)
        self.assertEqual(self.api.state["reads"], 1)
        self.fenced()
        self.deny("lease", delivery=delivery)
        self.assertTrue(rpc("withdrawn"))

    def test_native_cold_restore(self):
        self.start()
        job = rpc("notification")
        self.ok("admit", item=job)
        self.assertTrue(self.exchange.deliver(self.api, job, rpc))
        nonce = self.exchange.review(self.api, job, rpc)
        self.fenced()
        point = self.api.recovery_point()
        self.assertTrue(rpc("checkpoint", state=self.snapshot(), nonce=nonce))
        self.assertTrue(rpc("loss"))
        import probe
        probe.execute("pg_ctl", "-D", probe.DATA, "-m", "immediate", "-w", "stop")
        self.api.stop()
        probe.pg("start")
        self.exchange.cold_copy()
        self.api = self.new_channel()
        self.api.recover(point, lambda: rpc("witness"))
        self.deny("lease", delivery=job["event"]["delivery_id"])
        self.deny("check")
        keys = ("checkpoint", "generation", "paused", "fenced", "challenge",
                "observed_at", "request_hash", "observation")
        status = {key: self.api.state[key] for key in keys}
        self.assertTrue(rpc("restored", state=self.snapshot(), status=status))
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
