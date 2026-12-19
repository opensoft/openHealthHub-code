"""Regression checks for the 015 review. No live channels or installed actions."""
from contextlib import ExitStack, redirect_stdout
from io import StringIO
from pathlib import Path
from types import SimpleNamespace as Row
import json
import os
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from persistent import rotation as r, guardian, expiry, peer_case
from persistent.trial import Control

q = r.q


class CollectedProof(unittest.TestCase):
    def test_standalone_requires_clean_assembly_and_spec_at_entry(self):
        with patch.object(q, "revisions", side_effect=ValueError("dirty")), \
                patch.object(q.build_release, "revision", side_effect=AssertionError("compiled")):
            with self.assertRaisesRegex(ValueError, "dirty"):
                q.main(None)

    def test_input_change_after_installed_drills_blocks_report(self):
        with ExitStack() as stack:
            def fake(module, method, result=None):
                return stack.enter_context(patch.object(module, method, return_value=result))
            heads = q.revisions()
            changed = ("2"*40, "3"*40, heads[-1])
            fake(q, "revisions", heads)
            fake(q.build_release, "revision", heads[-1])
            fake(q.sites, "inputs", ())
            fake(q.sites, "verify_abandonment")
            fake(q, "preflight")
            fake(q, "compile_writer", b"binary")
            fake(q, "package", b"archive")
            fake(q, "control_scope", "1"*64)
            fake(q, "exercise")
            fake(q, "check_cases")
            def change(*args):
                q.revisions.return_value = changed
            fake(q, "installed").side_effect = change
            output = stack.enter_context(redirect_stdout(StringIO()))
            with self.assertRaises(ValueError):
                q.main(None)
            self.assertNotIn("drills verified", output.getvalue())

    def test_drills_and_trial_share_one_frozen_input(self):
        heads = q.revisions()
        frozen = heads, (), b"archive", "1"*64
        with patch.object(q, "day_inputs", return_value=frozen) as prepare, \
                patch.object(q, "main", return_value=frozen) as drills, \
                patch.object(r.subprocess, "run"), patch.object(expiry, "check"), \
                patch.object(r.trial, "check_clocks"), patch.object(q, "revisions", return_value=heads), \
                patch.object(r, "Series", side_effect=ValueError("trial")) as runner, \
                redirect_stdout(StringIO()):
            with self.assertRaisesRegex(ValueError, "trial"):
                r.qualify(Path("."))
            drills.assert_called_once()
            prepare.assert_not_called()
            self.assertIs(frozen, runner.call_args.args[0])

    def test_response_receipts_require_all_four_successes(self):
        self.assertTrue(hasattr(r, "response_results"))
        cases = ["test_expiry_even_when_poll_is_delayed", "test_proof_crossing_deadline_is_stale",
                 "test_backup_failure_survives_two_healthy_observations",
                 "test_automated_responsive_and_unavailable_cases"]
        ids = ["persistent.test_response.Responses." + case for case in cases]
        for invalid in ([], ids[:-1], ids[:-1] + ids[:1], ids+["extra"], ids[:-1]+["other"]):
            with self.assertRaises(ValueError):
                r.response_results(invalid, 0)
        with self.assertRaises(ValueError):
            r.response_results(ids, 1)
        r.response_results(ids[::-1], 0)

    def test_fixed_target_probe_uses_selected_revision(self):
        import runpy
        path = Path(__file__).with_name("test_qualification.py")
        head = q.revisions()[-1]
        selected = runpy.run_path(str(path))["Qualification"]("test_fixed_target_program")
        selected.setUp()
        with patch.object(q.build_release, "read", wraps=q.build_release.read) as reader:
            selected.test_fixed_target_program()
        self.assertTrue(reader.call_args_list)
        for call in reader.call_args_list:
            self.assertEqual(head, call.args[0])


class Continuity(unittest.TestCase):
    def test_idle_unfenced_writer_requires_current_authority(self):
        control = object.__new__(Control)
        control.failed = control.closed = control.measuring = False
        control.origin, control.birth, control.slot = True, r.now(), 0
        control.actors = Row(origin=r.elapsed(), current=lambda slot: False)
        control.rows = [Row(fenced=False)]
        self.assertFalse(control.live())
        control.rows[-1].fenced = True
        self.assertTrue(control.live())

    def test_guardian_requires_absence_of_retained_identity(self):
        targets = guardian.Targets()
        targets.seen = {"name":"a"*64}
        with patch.object(targets, "present", return_value=[]), \
                patch.object(guardian, "engine", return_value=b"a"*64+b"\n"), \
                patch.object(guardian.time, "sleep"):
            with self.assertRaises(ValueError):
                targets.stop()

    def test_old_worker_rejected_before_start_signature(self):
        segment = object.__new__(r.Segment)
        worker = "a"*64
        segment.series = Row(chain=Row(seen={r.digest(worker)}))
        segment.live = lambda: True
        with self.assertRaises(ValueError):
            segment.before(dict(operation="decide", payload=json.dumps(
                dict(command=dict(op="start", worker=worker)))))

    def test_terminal_deadline_is_in_the_raw_clock_domain(self):
        with patch.object(expiry, "elapsed", return_value=r.elapsed()+40000):
            left, right = os.pipe()
            with os.fdopen(left, "rb", 0) as stream, os.fdopen(right, "wb", 0) as sender:
                sender.write(b"armed\n")
                try:
                    answer = expiry.bounded_line(stream, 7, r.elapsed()+100)
                except ValueError:
                    self.fail("boot offset consumed raw deadline")
                self.assertEqual(answer, b"armed\n")

    def test_partial_record_cannot_exceed_a_single_deadline(self):
        self.assertTrue(hasattr(expiry, "bounded_line"))
        left, right = os.pipe()
        with os.fdopen(left, "rb", 0) as stream, os.fdopen(right, "wb", 0) as sender:
            sender.write(b"arm")
            start = r.elapsed()
            with self.assertRaises(ValueError):
                expiry.bounded_line(stream, 7, start+60)
            self.assertLess(r.elapsed()-start, 500)
            sender.write(b"armed\n")
            self.assertEqual(expiry.bounded_line(stream, 7, r.elapsed()+100), b"armed\n")
            sender.write(b"armed!!")
            with self.assertRaises(ValueError):
                expiry.bounded_line(stream, 7, r.elapsed()+100)


class IndependentObservation(unittest.TestCase):
    def peer(self):
        peer = object.__new__(peer_case.Peers)
        peer.test = "test_native_cold_restore"
        peer.current = lambda: True
        peer.histories = lambda: "history"
        peer.reviewed = True
        peer.query = dict(request_id="nonce")
        peer.workers = ["first"]
        peer.attestor = b"x"*44
        peer.attest = peer.inspect_journal = lambda _: True
        peer.fence_generation = peer.duration = peer.saved = None
        self.state = dict(paused=True, fenced=True, reads=1, jobs=1, settled=1, attempts=1,
                          checkpoint="c"*64, generation=1)
        return peer

    def test_checkpoint_requires_observed_fence(self):
        peer = self.peer()
        with self.assertRaises(ValueError):
            peer.checkpoint(self.state, "nonce")
        peer.fence_generation = 1
        peer.inspect_journal = lambda _: False
        with self.assertRaises(ValueError):
            peer.checkpoint(self.state, "nonce")

    def test_cold_restore_rejects_cached_state_alone(self):
        peer = self.peer()
        peer.fence_generation = 1
        peer.checkpoint(self.state, "nonce")
        peer.failed_at = r.now()-10
        with self.assertRaises(ValueError):
            peer.restored(self.state)
        self.assertIsNone(peer.duration)

    def test_direct_control_requires_one_independent_complete_effect(self):
        peer = self.peer()
        peer.test, peer.duration = "test_native_recovered_reply", 1
        peer.lookup, peer.interrupted = True, None
        peer.job = dict(event=dict(message_id="first"))
        peer.bindings, peer.sites = [{}, {}, {}], range(3)
        base = dict(accepted=0, receipts=0, events=0, deliveries=0, billing=0, batches=0, outbound=0)
        peer.before = [base]*3
        good = dict(base, accepted=1, receipts=1, events=1, deliveries=1)
        ledger = {"first":1}
        peer.relay = Mock()
        for name, wrong in (("accepted",2), ("receipts",0), ("events",0), ("deliveries",0),
                            ("billing",1), ("batches",1), ("outbound",1)):
            peer.relay.call.side_effect = [dict(receipts=ledger, reads=["nonce"]), ledger]
            peer.relay.handle.side_effect = [good,base,base,dict(message_id="other"),True,True,
                                             "read_final_facts",1,good,base,good | {name:wrong}]
            with self.assertRaises(ValueError):
                peer.compare("nonce")

    def test_historical_withdrawal_requires_installed_proof(self):
        self.assertIn("test_native_historical_withdrawal", q.NATIVE)
        with self.assertRaises(ValueError):
            q.check_cases([x for x in q.NATIVE if x != "test_native_historical_withdrawal"])

    def test_withdrawal_grant_checks_prior_each_time(self):
        self.assertTrue(hasattr(q, "History"))
        history = object.__new__(q.History)
        history.original = dict(delivery_id="original")
        history.job = dict(event=dict(delivery_id="withdrawal"))
        history.relay = Mock()
        history.waiting = False
        grant = dict(op="history", item=history.job, prior="original")
        history.relay.handle.return_value = False
        self.assertFalse(history.permitted(grant))
        history.relay.handle.return_value = True
        self.assertFalse(history.permitted(grant | {"prior":"other"}))
        self.assertFalse(history.permitted(grant | {"item":{}}))
        self.assertTrue(history.permitted(grant))
        history.relay.handle.return_value = False
        self.assertFalse(history.permitted(grant))

    def test_physical_backup_and_output_must_reject_fact_markers(self):
        from persistent import recovery
        from tempfile import TemporaryDirectory
        self.assertTrue(hasattr(recovery, "check_backup"))
        self.assertTrue(hasattr(recovery, "check_private"))
        for marker in (b"encounter-diagnosis", b"confirm_all_diagnoses", b"2026-12-12T10:00:00Z",
                       b"http://hl7.org/fhir/sid/icd-10-cm", b"SYN-123456789abcde"):
            with self.assertRaises(ValueError):
                recovery.check_private(b"error: " + marker + b" after")
            with TemporaryDirectory() as temp:
                path = Path(temp)
                (path / "base").write_bytes(b"0"*65532+marker)
                with self.assertRaises(ValueError):
                    recovery.check_backup(recovery.cold_image(path))
        with TemporaryDirectory() as temp:
            path = Path(temp)
            (path / "base").write_bytes(b"parseable"*1000)
            recovery.check_backup(recovery.cold_image(path))

    def test_historical_schedule_entry_is_retired(self):
        with self.assertRaisesRegex(ValueError, "retired"):
            q.qualify_day(None, None, None)

    def test_divergent_installed_inventory_never_reaches_intake(self):
        self.assertTrue(hasattr(q, "Enrollment"))
        captured = {"services": {"chart": {"store":"a"*64}}}
        def inspect():
            return json.loads(json.dumps(captured))
        snapshot = q.Enrollment(inspect)
        captured["services"]["chart"]["store"] = "b"*64
        with self.assertRaises(ValueError):
            snapshot.read()


if __name__ == "__main__":
    unittest.main()
