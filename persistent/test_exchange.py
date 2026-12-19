"""Black-box succession checks on an isolated, private PostgreSQL installation."""
from copy import deepcopy
from contextlib import ExitStack
import json
from pathlib import Path
import tempfile
import time
import unittest

from synthetic import ROOT, Rig, Signer, digest, keys, fresh, module, target
from probe import ident, item, new_route, receipt, sql


def now():
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME) // 1_000_000


def review(job):
    event = job["event"]
    return {"delivery": event["delivery_id"], "nonce": ident(), "consent": True, "finality": True,
                "revision": 1, "source": event["source_id"], "link": event["link_id"],
                "lineage": receipt(job)["event_sha256"], "mapping": event["mapping_pin"],
                "facts": "2.0", "relationship": "1.0", "purpose": "billing"}


class Writer(unittest.TestCase):
    def setUp(self):
        self.exchange = module(self, "exchange")
        self.keys = keys(self)
        self.binding = new_route()
        self.job = item(self.binding)
        self.delivery = self.job["event"]["delivery_id"]
        self.setup_writer()

    def decisions(self):
        # Explicit per-command synthetic approvals for isolated unit tests.
        # Installed drills use a different process with its own peer evidence.
        signer = Signer(self.enterContext(ExitStack()))

        def decide(message):
            command = json.loads(message[len(self.exchange.Session.domain):])["command"]
            gated = {"start", "resume", "settle", "history", "retry"}
            if command["op"] in gated and command != self.approval:
                return None
            return signer.sign(message)

        return signer.public, decide

    def setup_writer(self, initialize=True):
        self.approval = None
        decision, decide = self.decisions()
        release = self.keys["release"]
        profile = self.exchange.profile
        members = self.exchange.controls()
        source = (ROOT.parent / "source-revision").read_text()
        raw = profile.inventory(source, members)
        self.rig = Rig(self, self.keys, digest(raw), live=True)
        observe = getattr(self, "installed_target", None)
        if observe is None:
            row = target()
            observe = lambda: row
        approval = (self.external_approval if observe == getattr(self, "installed_target", None)
                    else profile.Approval(release.public, digest(raw), digest(members["operator.md"])))
        inputs = {"manifest": raw, "signature": release.sign(profile.DOMAIN + raw),
                      "approval": approval,
                      "observe": observe}
        topology = profile.snapshot(inputs["observe"])
        proof = release.sign(self.exchange.enrollment_message(digest(raw), self.binding,
                                                               decision, topology))
        self.work = Path(self.enterContext(tempfile.TemporaryDirectory(dir="/tmp")))
        class Channel(self.exchange.Session):
            # Change only frames at the test boundary. Keep arbitrary proof
            # overrides out of the trusted controller and the Rust binary.
            omit = None
            substitute = {}
            override = {}

            def frame(self, request):
                value = super().frame(request | self.override)
                self.last_payload = value["payload"]
                value["signatures"].pop(self.omit, None)
                for role, key in self.substitute.items():
                    value["signatures"][role] = key.sign(self.domain + value["payload"].encode()).hex()
                return value

        def channel():
            return Channel(self.work, self.binding, self.rig.authority, self.keys,
                           enrollment=(inputs, proof, topology), decision=decision, decide=decide,
                           observe=getattr(self, "observer", None))

        self.new_channel = channel
        self.api = channel()
        self.addCleanup(self.dispose)
        if initialize:
            self.api.open(initialize=True)

    def dispose(self):
        self.api.stop()
        sql("DROP TABLE IF EXISTS public.persistent")

    def call(self, op, **data):
        return self.api.send(op, **data)

    def ok(self, op, **data):
        self.approval = dict(op=op, **data)
        try:
            result = self.call(op, **data)
        finally:
            self.approval = None
        self.assertTrue(result["ok"], op)
        return result

    def reject_signed(self, op, **data):
        self.approval = dict(op=op, **data)
        try:
            self.deny(op, **data)
        finally:
            self.approval = None

    def deny(self, op, **data):
        self.assertFalse(self.call(op, **data)["ok"], op)

    def start(self, seconds=28800, key="worker"):
        return self.ok("start", worker=self.keys[key].public[12:].hex(),
                       until=now()+seconds*1000 if not self.api.state["generation"]
                       else self.api.state["until"])

    def lease(self):
        self.ok("admit", item=self.job)
        return self.ok("lease", delivery=self.delivery)["token"]

    def vote(self):
        token = self.lease()
        self.ok("vote", delivery=self.delivery, token=token)
        return token

    def settle(self):
        token = self.vote()
        self.ok("settle", proof=receipt(self.job), token=token)

    def rotate(self):
        self.rig.change("worker", generation=2, key=self.keys["replacement"].public.hex())
        self.api.worker = self.keys["replacement"]

    def restart(self):
        self.api.stop()
        self.api.open()

    def test_no_synthetic_proof_without_independent_decision(self):
        self.start()
        token = self.vote()
        self.deny("settle", token=token, proof=receipt(self.job))
        self.assertEqual(self.api.state["settled"], 0)

    def test_no_bare_absence_after_voted_timeout(self):
        self.start()
        token = self.vote()
        time.sleep(30.1)
        self.deny("retry", delivery=self.delivery, token=token, absent=True)

    def test_no_generic_window_or_resume_signature(self):
        self.deny("start", worker=self.keys["worker"].public[12:].hex(), until=now()+40000)
        self.start()
        self.ok("pause")
        self.deny("resume")

    def test_loss_of_source_during_worker_signature(self):
        self.start()
        sign = self.keys["worker"].sign

        def revoke(message):
            self.rig.change("source", revoked=True)
            return sign(message)
        self.keys["worker"].sign = revoke
        with self.assertRaisesRegex(ValueError, "^authority$"):
            self.call("admit", item=self.job)
        self.assertEqual(self.api.state["jobs"], 0)

    def test_signed_profile_required_for_enrollment(self):
        with self.assertRaisesRegex(ValueError, "^held$"):
            self.exchange.Session(self.work, self.binding, self.rig.authority, self.keys)
        self.assertTrue(hasattr(self.exchange, "verify_enrollment"))

    def test_generation_history_survives_reopen(self):
        self.start()
        self.ok("check")
        self.ok("fence")
        self.rotate()
        self.start(key="replacement")
        self.restart()
        self.assertEqual(self.api.state.get("prior_counts"), [1])

    def test_expiry_during_publication_leaves_hold(self):
        # Exercise the exact persistent interlock left by an interrupted
        # commit, without a test clock or a fault injection command.
        self.start()
        self.api.stop()
        (self.work / "publishing").write_bytes(b"hold")
        with self.assertRaises(ValueError):
            self.api.open()

    def test_disputed_predecessor_holds_queued_correction(self):
        self.start()
        self.settle()
        following = item(self.binding)
        original = self.job["event"]
        previous = original["change"]["targets"]
        following["sequence"] = 2
        following["event"].update(encounter_ref=original["encounter_ref"],
                                  change={"type": "correction", "previous": previous,
                                              "targets": [previous[0] | {"version": 2}]})
        self.ok("admit", item=following)
        delivery = following["event"]["delivery_id"]
        token = self.ok("lease", delivery=delivery)["token"]
        conflict = deepcopy(self.job)
        conflict["event"]["message_id"] = ident()
        self.deny("admit", item=conflict)
        self.deny("vote", token=token, delivery=delivery)

    def test_participant_revoke_never_grants_history(self):
        self.start()
        self.settle()
        self.ok("revoke")
        withdrawal = deepcopy(self.job)
        event = withdrawal["event"]
        event.update(source_event_id=ident(), message_id=ident(), delivery_id=ident(),
                     change={"type": "withdrawal", "reason": "withdrawn", "targets": event["change"]["targets"]})
        withdrawal["sequence"] = 2
        self.reject_signed("history", item=withdrawal, prior=self.delivery)

    def test_final_effect_check_sees_pause_after_vote(self):
        self.start()
        self.ok("admit", item=self.job)
        steps = []
        send = self.api.send

        def interrupt(op, **fields):
            result = send(op, **fields)
            if op == "vote":
                send("pause")
            return result

        def peer(operation, **data):
            if operation == "commit":
                steps.append(data["permit"])
                return False
            return True
        self.api.send = interrupt
        with self.assertRaises(ValueError):
            self.exchange.deliver(self.api, self.job, peer)
        self.assertEqual(steps, [False])

    def test_pipe_deadlines_cover_partial_frames_and_backpressure(self):
        self.assertTrue(hasattr(self.exchange, "read_frame"))
        self.assertTrue(hasattr(self.exchange, "write_frame"))
        import os
        for writing in (False, True):
            read, write = os.pipe()
            try:
                os.write(write, b"{")
                deadline = now()+30
                if writing:
                    with self.assertRaises(TimeoutError):
                        self.exchange.write_frame(write, b"x"*262144, deadline)
                else:
                    with self.assertRaises(TimeoutError):
                        self.exchange.read_frame(read, deadline)
            finally:
                os.close(read)
                os.close(write)

    def test_cold_clone_refuses_stale_database_state(self):
        self.start()
        self.settle()
        self.assertTrue(hasattr(self.exchange, "cold_copy"))
        import probe
        initial = probe.DATA
        self.api.stop()
        self.exchange.cold_copy()
        self.api.open()
        self.ok("pause")
        self.ok("fence")
        point = self.api.recovery_point()
        checkpoint = self.api.state["checkpoint"]
        self.api.stop()
        probe.pg("stop")
        probe.DATA = initial
        probe.pg("start")
        self.api = self.new_channel()
        with self.assertRaises(ValueError):
            self.api.recover(point, lambda: checkpoint)
        self.assertIsNone(self.api.process)

    def test_new_window_after_real_expiry_requires_explicit_resume(self):
        first = self.start(seconds=2)
        time.sleep(2.05)
        self.ok("fence")
        self.rotate()
        worker = self.keys["replacement"].public[12:].hex()
        self.deny("start", worker=worker, until=now()+50000)
        next_window = self.ok("start", worker=worker, until=now()+50000)
        self.assertGreater(next_window["until"], first["until"])
        self.assertTrue(next_window["paused"])
        self.deny("check")
        self.ok("resume")
        self.ok("check")

    def test_paused_successor_cannot_implicitly_resume(self):
        self.start()
        self.ok("pause")
        self.ok("fence")
        self.rotate()
        self.assertTrue(self.start(key="replacement")["paused"])
        self.deny("check")
        self.deny("resume")
        self.ok("resume")
        self.ok("check")

    def test_signed_conflict_remains_held(self):
        self.start()
        token = self.vote()
        self.assertTrue(hasattr(self, "reject_signed"))
        self.reject_signed("settle", token=token,
                           proof=receipt(self.job) | {"recipient_id": ident()})
        self.restart()
        self.reject_signed("settle", token=token, proof=receipt(self.job))
        self.assertEqual(self.api.state["settled"], 0)

    def test_fresh_controller_recovers_only_current_paused_fence(self):
        self.start()
        self.settle()
        self.assertTrue(hasattr(self.api, "recovery_point"))
        with self.assertRaises(ValueError):
            self.api.recovery_point()
        self.ok("pause")
        self.ok("fence")
        point = self.api.recovery_point()
        checkpoint = self.api.state["checkpoint"]
        self.api.stop()
        self.api = self.new_channel()
        def observe():
            return fresh()
        with self.assertRaises(ValueError):
            self.api.recover(point, observe)
        self.api = self.new_channel()
        self.api.recover(point, lambda: checkpoint)
        self.assertEqual(self.api.state["settled"], 1)
        self.assertTrue(self.api.state["paused"] and self.api.state["fenced"])
        self.deny("lease", delivery=self.delivery)
        self.rotate()
        self.start(key="replacement")
        self.deny("check")
        self.ok("resume")
        self.deny("lease", delivery=self.delivery)

    def test_writer_attestation_must_follow_acceptance(self):
        from persistent.custody import DER
        from distribution import seal
        self.start()
        self.ok("admit", item=self.job)
        self.assertIn("attestor", self.api.state)
        frame = self.api.frame
        requests = []

        def observe(request):
            requests.append(self.exchange.canonical(request))
            return frame(request)
        self.api.frame = observe
        result = self.ok("lease", delivery=self.delivery)
        public = DER + bytes.fromhex(result["attestor"])
        proof = bytes.fromhex(result["accepted"])
        message = self.exchange.ACCEPTED + result["accepted_until"].to_bytes(8, "big") + requests[0]
        self.assertTrue(seal.authentic(public, proof, message))
        self.assertFalse(seal.authentic(public, proof, message+b"x"))
        self.deny("lease", delivery=self.delivery)
        self.assertNotIn("accepted", self.api.state)

    def test_active_writer_refuses_observed_stop_marker(self):
        self.start()
        before = self.api.state["checkpoint"]
        (self.work / "external-stop").write_bytes(b"hold")
        with self.assertRaises(ValueError):
            self.call("admit", item=self.job)
        self.assertEqual((self.work / "witness").read_text(), before)

    def test_real_escalation_and_independent_stop(self):
        import os
        import signal
        recovery = module(self, "recovery")
        self.assertTrue(hasattr(recovery, "emergency"))
        self.start()
        self.ok("admit", item=self.job)
        process = self.api.process
        checkpoint = self.api.state["checkpoint"]
        notices = []
        key = bytes.fromhex(fresh())
        stack = self.enterContext(ExitStack())
        primary, backup = Signer(stack), Signer(stack)
        offsets = []
        def deliver(notice):
            offsets.append(now() - origin)
            notices.append(notice)
        receiver = recovery.Monitor(key, deliver, primary.public, backup.public)
        origin = receiver.start
        for step in range(8):
            due = origin + step*5000
            time.sleep(max(0, (due-now())/1000))
            self.assertIsNone(process.poll())
            self.assertEqual(sql("SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND granted"), "1")
            self.assertEqual((self.work / "witness").read_text(), checkpoint)
            row = {"alive": True, "authority": True, "storage": True, "route": "active", "authorized": 1,
                       "queued": self.api.state["jobs"], "held": 0, "uncertain": 0, "rejected": 0, "expired": 0,
                       "disposal": "pending", "progress": self.api.state["settled"]}
            status = receiver.sample(recovery.telemetry.sign(key, step, row))
            if step == 0:
                # Anchor to the first completed observation. Query latency is not stall time.
                origin = now()
            self.assertEqual("stall" in status["incidents"], step >= 6)
        self.assertEqual([item["to"] for item in notices], ["primary", "backup"])
        proof = backup.sign(receiver.receipt(notices[-1]))
        self.assertTrue(receiver.acknowledge(notices[-1], proof))
        offsets.append(now() - origin)
        os.kill(process.pid, signal.SIGSTOP)

        def pause():
            # Send the normal signed pause but leave termination to the external holder.
            request = {k: self.api.state[k] for k in ("challenge", "checkpoint", "generation")}
            request.update(expires=now()+1800, command={"op":"pause"})
            signed = self.exchange.canonical(self.api.frame(request)) + b"\n"
            self.exchange.write_frame(process.stdin.fileno(), signed, request["expires"])
            offsets.append(now() - origin)
            try:
                self.exchange.read_frame(process.stdout.fileno(), now()+250)
            except TimeoutError:
                offsets.append(now() - origin)
                raise
            return True

        def fence():
            self.assertEqual(len(offsets), 5)
            self.assertIsNone(process.poll())
            self.assertEqual(recovery.emergency(self.api, self.keys["fence"].sign), "fenced")
            offsets.append(now() - origin)

        def ceased():
            return (process.poll() is not None and
                    sql("SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND granted") == "0"
                    and (self.work / "witness").read_text() == checkpoint)

        self.assertEqual(recovery.stop(pause, fence, ceased), "fenced")
        offsets.append(now() - origin)
        self.stop_offsets = offsets
        with self.assertRaises(ValueError):
            self.api.open()

    def test_unauthorized_external_stop_cannot_terminate(self):
        recovery = module(self, "recovery")
        self.assertTrue(hasattr(recovery, "emergency"))
        self.start()
        with self.assertRaises(ValueError):
            recovery.emergency(self.api, self.keys["worker"].sign)
        self.ok("check")

    def test_external_stop_marker_cannot_be_reopened(self):
        self.start()
        self.api.stop()
        (self.work / "external-stop").write_bytes(b"hold")
        with self.assertRaises(ValueError):
            self.api.open()

    def test_writer_authenticates_actual_service_deadline(self):
        state = self.start(seconds=2)
        time.sleep(0.35)
        checked = self.ok("check")
        self.assertIn("accepted_until", checked)
        self.assertLessEqual(checked["accepted_until"], state["deadline"])

    def test_witness_change_cannot_reopen_rejected_recovery(self):
        self.start()
        self.ok("pause")
        self.ok("fence")
        point = self.api.recovery_point()
        checkpoint = self.api.state["checkpoint"]
        self.api.stop()
        self.api = self.new_channel()
        proof = iter((checkpoint, fresh()))
        def observe():
            return next(proof)
        with self.assertRaises(ValueError):
            self.api.recover(point, observe)
        with self.assertRaises(ValueError):
            self.api.open()
        self.assertIsNone(self.api.state)
        self.api.recover(point, lambda: checkpoint)
        self.assertTrue(self.api.state["paused"] and self.api.state["fenced"])

    def test_disabled_and_no_shared_or_missing_votes(self):
        self.deny("admit", item=self.job)
        self.reject_signed("start", worker=self.keys["source"].public[12:].hex(), until=now()+40000)
        for role in ("source", "destination", "approver", "operator", "observer", "worker"):
            with self.subTest(role=role):
                self.api.omit = role
                self.reject_signed("start", worker=self.keys["worker"].public[12:].hex(), until=now()+40000)
                self.assertEqual(self.api.state["generation"], 0)
        self.api.omit = None
        self.start()

    def test_cannot_open_another_writer_or_reset_count(self):
        state = self.start()
        other = self.api.spawn(False)
        with other:
            self.assertNotEqual(other.wait(timeout=5), 0)
        self.ok("admit", item=self.job)
        before = self.api.state
        self.restart()
        self.assertEqual(before["count"], self.api.state["count"])
        self.assertEqual(state["deadline"], self.api.state["deadline"])
        self.reject_signed("start", worker=self.keys["replacement"].public[12:].hex(), until=state["until"])

    def test_sealed_checkpoint_excludes_a_newer_revocation(self):
        recovery = module(self, "recovery")
        self.start()
        self.ok("pause")
        self.ok("fence")
        point = self.api.recovery_point()
        self.restart()
        self.ok("revoke")
        self.assertNotEqual(self.api.state["checkpoint"], point[0])
        self.assertTrue(hasattr(recovery, "sealed_journal"))
        live = sql("SELECT encode(sha256(body),'hex') FROM public.persistent")
        self.assertFalse(recovery.sealed_journal(point[0], 0, live.encode()))

    def test_writer_signs_live_pause_after_read_without_conveying_acceptance(self):
        from distribution import seal
        from persistent.custody import DER
        self.start()
        self.ok("pause")
        self.ok("fence")
        previous = self.api.state["challenge"]
        self.deny("check")
        state = self.api.state
        self.assertIn("observation", state)
        self.assertNotIn("accepted", state)
        self.assertNotEqual(previous, state["challenge"])
        key = DER + bytes.fromhex(state["attestor"])
        row = {k: state[k] for k in ("checkpoint", "generation", "paused", "fenced",
                                      "challenge", "observed_at", "request_hash")}
        row["request_hash"] = self.exchange.sha256(self.api.last_payload.encode()).hexdigest()
        proof = bytes.fromhex(state["observation"])
        domain = b"openHealthHub/persistent/status/v1\0"
        self.assertTrue(seal.authentic(key, proof, domain+self.exchange.canonical(row)))
        for k, change in (("paused", False), ("observed_at", 1), ("request_hash", fresh())):
            self.assertFalse(seal.authentic(key, proof, domain+self.exchange.canonical(row | {k: change})))

    def test_real_database_restart_and_rollback_refusal(self):
        self.start()
        stale = (self.work / "witness").read_bytes()
        self.ok("admit", item=self.job)
        self.api.stop()
        from probe import pg
        pg("stop")
        pg("start")
        self.api.open()
        self.assertEqual(self.api.state["jobs"], 1)
        self.api.stop()
        (self.work / "witness").write_bytes(stale)
        with self.assertRaises(ValueError):
            self.api.open()

    def test_missing_witness_holds_after_restart(self):
        self.start()
        self.api.stop()
        (self.work / "witness").unlink()
        with self.assertRaises(ValueError):
            self.api.open()

    def test_stale_checkpoint_and_prior_key_fenced(self):
        self.start()
        self.ok("admit", item=self.job)
        before = self.api.state
        self.ok("fence")
        self.deny("lease", delivery=self.delivery)
        self.reject_signed("start", worker=self.keys["worker"].public[12:].hex(), until=before["until"])
        self.rotate()
        self.api.override = {"checkpoint": before["checkpoint"]}
        self.reject_signed("start", worker=self.api.worker.public[12:].hex(), until=before["until"])
        self.api.override = {}
        self.restart()
        new = self.start(key="replacement")
        self.assertEqual((new["generation"], new["jobs"]), (2, 1))
        self.api.substitute = {"worker": self.keys["worker"]}
        self.deny("lease", delivery=self.delivery)
        self.api.substitute = {}
        self.ok("lease", delivery=self.delivery)

    def test_budget_retires_across_restart(self):
        self.start()
        for _ in range(64):
            self.ok("check")
        self.restart()
        self.assertEqual(self.api.state["count"], 64)
        self.deny("check")
        self.deny("admit", item=self.job)
        self.ok("fence")

    def test_real_deadline_cannot_be_renewed_by_restart(self):
        state = self.start()
        self.assertEqual(state["deadline"]-state["started"], 240000)
        self.ok("check")
        self.restart()
        self.assertEqual(self.api.state["deadline"], state["deadline"])
        time.sleep(max(0, (state["deadline"]-now())/1000)+0.02)
        self.deny("check")
        self.restart()
        self.deny("admit", item=self.job)
        self.ok("fence")

    def test_window_or_pause_cannot_be_bypassed(self):
        # Allow the real signing round trips to finish before testing expiration.
        # The original granted deadline must survive both rejected and valid resumes.
        state = self.start(seconds=10)
        until = state["until"]
        self.ok("pause")
        self.deny("check")
        self.api.substitute = {"approver": self.keys["operator"]}
        self.reject_signed("resume")
        self.api.substitute = {}
        resumed = self.ok("resume")
        self.assertEqual(resumed["until"], until)
        self.assertLess(now(), until)
        time.sleep(max(0, (until-now())/1000)+0.05)
        self.assertGreaterEqual(now(), until)
        self.deny("check")
        self.ok("fence")
        self.rotate()
        self.deny("start", worker=self.api.worker.public[12:].hex(), until=now()+20000)

    def test_no_stale_vote_or_rebinding(self):
        self.start()
        token = self.lease()
        for role in ("source", "destination", "operator", "approver", "worker"):
            self.api.omit = role
            self.deny("vote", token=token, delivery=self.delivery)
        self.api.omit = None
        self.ok("revoke")
        self.deny("vote", token=token, delivery=self.delivery)
        self.restart()
        self.reject_signed("resume")
        self.deny("admit", item=item(self.binding | {"link_id": ident()}))

    def test_retirement_survives_handoff(self):
        self.start()
        token = self.lease()
        self.ok("retire")
        self.deny("vote", token=token, delivery=self.delivery)
        self.ok("fence")
        self.rotate()
        self.reject_signed("start", worker=self.api.worker.public[12:].hex(), until=self.api.state["until"])

    def test_wrong_origin_or_contract(self):
        self.start()
        for key, value in (("profile", "OpenEMR-8.6.0"), ("facts_pin", "1.0"),
                           ("mapping_pin", fresh()), ("link_pin", fresh()),
                           ("tenant_id", ident()), ("source_id", ident()),
                           ("purpose", "other"), ("destination_id", ident())):
            self.deny("admit", item=item(self.binding | {key: value}))
        self.deny("admit", item=self.job | {"facts": "private-marker"})
        self.assertEqual(self.api.state["jobs"], 0)

    def test_uncertain_vote_and_wrong_receipt_never_resend(self):
        self.start()
        token = self.vote()
        self.deny("vote", token=token, delivery=self.delivery)
        self.reject_signed("settle", proof=receipt(self.job) | {"recipient_id": ident()}, token=token)
        self.restart()
        self.deny("lease", delivery=self.delivery)
        self.reject_signed("settle", proof=receipt(self.job), token=token)
        self.assertEqual(self.api.state["settled"], 0)

    def test_action_alone_cannot_settle_a_native_delivery(self):
        self.start()
        self.ok("admit", item=self.job)

        def acknowledgement(operation, **fields):
            if operation == "confirm":
                return "read_final_facts"
            return True

        with self.assertRaisesRegex(ValueError, "^held$"):
            self.exchange.deliver(self.api, self.job, acknowledgement)
        self.restart()
        self.assertEqual(self.api.state["settled"], 0)
        self.deny("lease", delivery=self.delivery)

    def test_source_refusal_never_reports_a_settled_receipt(self):
        self.start()
        self.ok("admit", item=self.job)

        def unavailable(operation, **fields):
            if operation == "confirm":
                return "read_final_facts"
            return operation != "finish"

        try:
            self.exchange.deliver(self.api, self.job, unavailable)
        except ValueError:
            pass
        self.restart()
        self.assertEqual(self.api.state["settled"], 0)
        self.deny("lease", delivery=self.delivery)

    def test_no_implicit_retry_after_lost_reply(self):
        self.start()
        token = self.vote()
        self.restart()
        self.deny("lease", delivery=self.delivery)
        self.deny("retry", delivery=self.delivery, token=token, absent=False)
        self.deny("read", **review(self.job))
        self.assertEqual(self.api.state["attempts"], 1)

    def test_explicit_absence_backoff_and_three_attempts(self):
        self.start()
        token = self.lease()
        for attempt in (1, 2, 3):
            args = {"delivery": self.delivery, "token": token, "absent": True}
            self.reject_signed("retry", **args)
            time.sleep(30.1)
            if attempt == 3:
                self.reject_signed("retry", **args)
                break
            self.api.omit = "destination"
            self.reject_signed("retry", **args)
            self.api.omit = None
            self.ok("retry", **args)
            self.deny("lease", delivery=self.delivery)
            time.sleep(2**attempt+0.05)
            token = self.ok("lease", delivery=self.delivery)["token"]
        self.assertEqual(self.api.state["attempts"], 3)

    def test_spent_reads_and_delivery_survive_succession(self):
        self.start()
        self.settle()
        request = review(self.job)
        self.ok("read", **request)
        self.ok("release", **request)
        self.deny("release", **request)
        self.ok("fence")
        self.rotate()
        self.start(key="replacement")
        self.deny("read", **request)
        self.deny("admit", item=self.job)
        self.deny("lease", delivery=self.delivery)
        self.assertEqual(self.api.state["settled"], 1)

    def test_read_requires_fresh_exact_authority_at_release(self):
        self.start()
        self.settle()
        for key, value in (("facts", "1.0"), ("relationship", "2.0"), ("mapping", fresh()),
                           ("finality", False), ("source", ident()), ("consent", False),
                           ("lineage", fresh()), ("revision", 2), ("link", ident()),
                           ("purpose", "other")):
            self.deny("read", **(review(self.job) | {key: value}))
        request = review(self.job)
        self.ok("read", **request)
        self.deny("release", **(request | {"consent": False}))
        self.ok("pause")
        self.deny("release", **request)

    def test_predecessor_and_historical_identity(self):
        self.start()
        withdrawal = deepcopy(self.job)
        event = withdrawal["event"]
        event.update(source_event_id=ident(), message_id=ident(), delivery_id=ident(),
                     change={"type": "withdrawal", "reason": "withdrawn", "targets": event["change"]["targets"]})
        withdrawal["sequence"] = 2
        self.deny("admit", item=withdrawal)
        self.settle()
        self.ok("unlink")
        self.deny("admit", item=withdrawal)
        self.deny("history", item=withdrawal, prior=self.delivery)
        self.reject_signed("history", item=withdrawal, prior=ident())
        self.ok("history", item=withdrawal, prior=self.delivery)
        delivery = event["delivery_id"]
        token = self.ok("lease", delivery=delivery)["token"]
        self.ok("pause")
        self.deny("vote", delivery=delivery, token=token)
        self.deny("read", **review(self.job))
