"""Independent probes for the disposable supervisor, without any site traffic."""
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import rehearse
import schedule
from probe import item, new_route, receipt


class Supervisor(unittest.TestCase):
    def setUp(self):
        self.binding = new_route()
        self.task = item(self.binding)
        self.runbook = rehearse.Runbook([object(), object()], self.binding, object())

    def test_failed_rehearsal_stops_remaining_phases(self):
        calls = []

        class Broken(unittest.TestCase):
            def test_loss(self):
                calls.append("lost")
                self.fail("required stop")

            def test_transfer(self):
                calls.append("forbidden")

        with self.assertRaises(RuntimeError):
            rehearse.run_cases(Broken, ("test_loss", "test_transfer"))
        self.assertEqual(calls, ["lost"])

    def test_receiver_boundary_discards_transient_response(self):
        import importlib
        with patch.dict(sys.modules, {"fixture": Mock(), "frappe": Mock(), "committed": Mock(),
                                      "siteio": Mock()}):
            site = importlib.import_module("guarded")
            tx = Mock()
            tx.peer.role = "practice"
            frame = {"version": "2.0"}
            tx.peer.module.return_value.receive.return_value = "transient"
            self.assertEqual(site.interrupt_receiver(tx, frame, "before"), {"boundary": "before"})

    def test_failed_phase_never_continues(self):
        calls = []

        class Broken(unittest.TestCase):
            def test_a(self):
                calls.append("unsafe")
                self.skipTest("missing evidence")

            def test_b(self):
                calls.append("sent")

        with self.assertRaises(RuntimeError):
            rehearse.run_cases(Broken, ("test_a", "test_b"))
        self.assertEqual(calls, ["unsafe"])

    def test_current_peers_required_at_approval(self):
        run = self.runbook
        run.settled.append(self.task)
        before = {"id": "original"}
        after = {"id": "changed"}
        run.relay.call = Mock(side_effect=[{"receipts": before, "reads": []}, before,
                                          {"receipts": after, "reads": []}, after])
        run.request = Mock(side_effect=lambda action, **data: "denied" if action == "invalidate" else "ok")
        self.assertEqual(run.compare(), "ok")
        self.assertEqual(run.resume("approver"), "denied")
        self.assertEqual(run.request.call_args.args[0], "invalidate")

    def test_receipt_after_restore(self):
        run = self.runbook
        run.request = Mock(return_value={"delivery": self.task["event"]["delivery_id"]})
        run.status = Mock(return_value={"path": "hub"})
        run.forward = Mock(return_value=True)
        run.relay.call = Mock(return_value={})
        run.pause_restore = Mock()

        def handle(index, operation, **data):
            if operation == "confirm":
                return None if run.pause_restore.called else "read_final_facts"
            return 1

        run.relay.handle = Mock(side_effect=handle)
        with patch.object(rehearse.sites, "authority", return_value=True):
            with self.assertRaises(ValueError):
                run.deliver(self.task, "restore")
        self.assertTrue(run.pause_restore.called)
        self.assertEqual([c.args[0] for c in run.request.call_args_list], ["assign"])
        self.assertEqual([c.args[1] for c in run.relay.handle.call_args_list], ["confirm"])

    def test_full_comparison_reaches_installed_peer(self):
        import importlib
        import io
        from probe import encoded, ident
        tasks = []
        for _ in range(8):
            task = item(self.binding)
            task["event"]["change"]["targets"].extend(
                dict(kind="Condition", ref=ident(), version=1) for _ in range(127))
            tasks.append(task)
        frame = {"action": "observe", "tasks": tasks}
        wire = encoded(frame) + b"\n"
        self.assertGreater(len(wire), 65536)
        with patch.dict(sys.modules, {"fixture": Mock(), "frappe": Mock(), "committed": Mock(),
                                      "siteio": Mock()}):
            site = importlib.import_module("guarded")
            stream = io.BytesIO()
            site.response(stream, frame)
            stream.seek(0)
            observed = site.receive(stream)
            self.assertEqual(observed, frame)
            observed["tasks"][-1]["event"]["change"]["targets"][-1]["version"] += 1
            self.assertNotEqual(encoded(observed), encoded(frame))

    def test_reject_unproven_hold_before_assignment(self):
        run = self.runbook
        run.held = [item(self.binding)]
        run.request = Mock(side_effect=AssertionError("premature assignment"))
        run.relay.call = Mock(return_value=False)
        with patch.object(rehearse.sites, "authority", return_value=True):
            with self.assertRaises(ValueError):
                run.send("direct", self.task)
        run.request.assert_not_called()

    def test_held_checkpoint(self):
        run = self.runbook
        run.request = Mock(return_value="ok")
        run.relay.call = Mock(side_effect=[{"receipts": {}, "reads": []}, {}])
        run.hold(self.task)
        self.assertEqual(run.compare(), "ok")
        self.assertEqual(run.request.call_args.kwargs["held"], [self.task])
        self.assertEqual(run.request.call_args.kwargs["tasks"], [])
        for call in run.relay.call.call_args_list:
            self.assertEqual(call.kwargs["held"], [self.task])

    def test_full_backlog_reaches_host(self):
        import subprocess
        from probe import encoded, ident
        rows = []
        for _ in range(8):
            task = item(self.binding)
            task["event"]["change"]["targets"].extend(
                {"kind": "Condition", "ref": ident(), "version": 1} for _ in range(127))
            rows.append(task)
        payload = encoded(rows)
        self.assertGreater(len(payload), 65536)
        echo = ("import sys;sys.stdin.buffer.readline();"
                "sys.stdout.buffer.write(sys.argv[1].encode()+b'\\n')")
        with subprocess.Popen([sys.executable, "-IB", "-c", echo, payload],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE) as source:
            self.runbook.peers[0] = source
            try:
                with patch.object(rehearse.sites, "authority", return_value=True):
                    self.assertEqual(self.runbook.sweep(), rows)
            finally:
                source.kill()

    def test_observation_counts_toward_wait(self):
        costs = []

        def observe(*args):
            costs.append(18)
            return 60

        with self.assertRaises(TimeoutError):
            schedule.await_ready(observe, sleep=costs.append, clock=lambda: sum(costs))
        self.assertLessEqual(sum(costs), 60)

    def guarded(self):
        stubs = {name: Mock() for name in ("frappe", "committed", "fixture", "siteio")}
        stubs["fixture"].check = self.assertTrue
        with patch.dict(sys.modules, stubs):
            import guarded
        return guarded

    def after_holds(self, observations):
        gate = self.guarded()
        transaction = Mock()
        transaction.peer.role = "chart"
        self.elapsed = []
        self.rejections = []
        clock = Mock(monotonic=lambda: sum(self.elapsed), sleep=self.elapsed.append)

        def reject(*_):
            self.rejections.append(sum(self.elapsed))

        with patch.object(gate, "time", clock), patch.object(gate, "next_due",
                side_effect=observations), patch.object(gate, "reject_local", side_effect=reject):
            return gate.ready_after_holds(transaction, [{"event": {"message_id": "hold"}}], "later")

    def test_held_head_still_early(self):
        self.assertTrue(self.after_holds([("hold", 1, 6), ("hold", 1, 1), ("hold", 1, 0),
                                         ("later", 0, 0)]))
        self.assertEqual(len(self.rejections), 1)
        self.assertGreaterEqual(self.rejections[0], 7)
        self.assertLess(sum(self.elapsed), 15)

    def test_changed_held_head(self):
        for fresh in (("other", 1, 0), ("hold", 2, 0), ("later", 0, 0)):
            with self.subTest(sample=fresh), self.assertRaises(AssertionError):
                self.after_holds([("hold", 1, 6), fresh])
            self.assertEqual(self.rejections, [])

    def test_stuck_held_head(self):
        with self.assertRaises(AssertionError):
            self.after_holds([("hold", 2, 6)] * 5)
        self.assertLess(sum(self.elapsed), 15)
        self.assertEqual(self.rejections, [])

    def test_second_native_retry(self):
        row = ("pending", 2, "ready", "retry", 220)
        self.assertEqual(schedule.remaining("pending", [row], 100, attempt=2), 120)
        with self.assertRaises(ValueError):
            schedule.remaining("pending", [row], 100, attempt=1)

    def test_queue_after_two_absences(self):
        run = self.runbook
        run.relay.call = Mock(return_value=True)
        run.lease = dict(delivery=self.task["event"]["delivery_id"], attempt=2)
        run.request = Mock(return_value=4)
        run.sweep = Mock(return_value=[self.task, item(self.binding)])
        with patch.object(rehearse.time, "sleep") as wait:
            run.retry(self.task)
            self.assertEqual(wait.call_args.args, (4,))

    def test_actions_from_original_notice(self):
        for notice, action in (("correction", "read_corrected_facts"),
                               ("withdrawal", "review_withdrawal")):
            self.task["event"]["change"]["type"] = notice
            self.assertEqual(receipt(self.task)["action"], action)

    def test_sequence_from_committed_position(self):
        run = self.runbook
        row = self.task["event"]
        run.relay.call = Mock(return_value=[dict(event=row, sequence=2)])
        with patch.object(rehearse.sites, "authority", return_value=True):
            self.assertEqual(run.sweep(), [dict(event=row, sequence=2)])

    def test_block_effect_on_retirement(self):
        run = self.runbook
        run.request = Mock(return_value={"result": "denied", "path": "paused"})
        with patch.object(rehearse.sites, "authority", return_value=True):
            self.assertFalse(run.authorize_commit({"expires": 1}, "hub"))
            self.assertFalse(run.authorize_commit({"expires": 1}, "direct"))


if __name__ == "__main__":
    unittest.main()
