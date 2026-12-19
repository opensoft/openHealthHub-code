"""The live launcher must never turn enrollment, missed evidence or rehearsal into a run."""
from contextlib import ExitStack
from importlib import util
from pathlib import Path
import socket
import sys
import unittest
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from persistent import qualification as q
from persistent.synthetic import fresh


class LaunchTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(util.find_spec("persistent.live"))
        from persistent import live
        self.live = live

    def test_launch_needs_two_separately_controlled_endpoints(self):
        with self.live.Fleet() as fleet:
            original = [dict(r) for r in fleet.keys]
            humans = {"operator": original[1]["operator"].hex(), "presence": original[1]["stop"].hex(),
                          "coordinator": original[1]["observer"].hex()}
            scope = fresh()
            with self.assertRaises(ValueError):
                self.live.prepare(scope, ["f"*40]*3, fleet.keys, humans)
            self.assertEqual(original, fleet.keys)
            scope = fresh()
            with self.assertRaises(ValueError):
                self.live.prepare(scope, ["f"*40]*3, fleet.keys, {"presence": humans["presence"]})

    def test_attended_qualification_retired_before_any_probe(self):
        from unittest.mock import patch
        with patch.object(self.live, "cleared", side_effect=ValueError("gate")) as probe:
            path = Path(".")
            with self.assertRaisesRegex(ValueError, "retired"):
                self.live.run_day(path)
            probe.assert_not_called()

    def test_closed_fault_labels_only(self):
        self.assertTrue(hasattr(self.live, "reason"))
        self.assertEqual("hidden-page", self.live.reason({"hold": "hidden-page"}))
        self.assertEqual("channel", self.live.reason({"hold": "lost-focus"}))
        self.assertEqual("channel", self.live.reason({"hold": "unbounded text"}))
        self.assertEqual("channel", self.live.reason({"hold": "lost-focus", "private": True}))
        self.assertEqual("channel", self.live.reason({"hold": {"cause": "lost-focus"}}))

    def test_public_port_validation(self):
        self.assertTrue(self.live.port({"port": 52000}) == 52000)
        for p in (0, 1000, 65536, True, "52000"):
            with self.assertRaises(ValueError):
                self.live.port({"port": p})

    def test_strict_limited_frames(self):
        from io import BytesIO
        self.assertEqual({"port":12000}, self.live.frame(BytesIO(b'{"port":12000}\n')))
        for row in (b"", b"{}", b'[]\n', b" "*8192+b"{}\n"):
            stream = BytesIO(row)
            with self.assertRaises(ValueError):
                self.live.frame(stream)

    def test_loss_trips_stop_and_latches_before_connection(self):
        trip = Mock()
        switch = self.live.Interlock()
        switch.trip()
        with self.assertRaises(ValueError):
            switch.attach(trip)
        switch = self.live.Interlock()
        switch.attach(trip)
        switch.trip()
        switch.trip()
        trip.assert_called_once_with()

    def test_raw_channel_reply_is_matched_to_an_outstanding_role(self):
        bridge = self.live.Relay()
        with self.assertRaises(ValueError):
            bridge.reply({"role": "operator", "signature": "01"*64})
        with self.assertRaises(ValueError):
            bridge.reply({"role": "presence", "signature": "01"*64})

    def test_no_early_retirement_without_verified_closure(self):
        with ExitStack() as stack:
            from persistent.synthetic import Signer
            ids = [{r: Signer(stack).public for r in q.roles(i==0)} for i in range(3)]
            pipes = [{}, {}, {}]
            for row, roles in zip(pipes, ids):
                for role in roles:
                    a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
                    row[role] = stack.enter_context(a)
                    stack.enter_context(b)
            schedule = q.plan(fresh(), q.utc_ms()+30000, 0, ids)
            roster = self.live.Shifts(schedule, pipes, Mock())
            with self.assertRaises(ValueError):
                roster.retire(0)
            self.assertEqual(0, roster.slot)

    def test_only_fixed_committed_bridge_and_no_preapproved_time(self):
        program = self.live.program(fresh(), ["b"*40]*3)
        self.assertIn("liveDesk(", program)
        self.assertNotIn("test_live_desk", program)
        self.assertNotIn("qualify_day(", program)
        with self.assertRaises(ValueError):
            self.live.program("", [])


if __name__ == "__main__":
    unittest.main()
