"""Loss of a writer must never authorize the next operator decision."""
from contextlib import contextmanager
import json
import unittest
from unittest.mock import patch

import receiver
from samples import KEY, reading
import stations
from telemetry import Receiver, sign


class Observer(unittest.TestCase):
    def test_closed_writer_is_a_miss_and_does_not_kill_receiver(self):
        clock = receiver.LocalClock()
        now = [0]
        def wait(seconds):
            now[0] += round(seconds*1000)
        with patch.object(clock, "read", lambda: now[0]), patch("receiver.time.sleep", wait), \
             patch("receiver.select.select", return_value=([0], [], [])), \
             patch("receiver.os.read", side_effect=[sign(KEY, 0, reading()).hex().encode()+b"\n",
                                                    b"", b""]) as reads:
            rows = []
            receiver.sample(KEY, clock, rows.append, 3)
        self.assertEqual(now, [15000])
        self.assertLessEqual(reads.call_count, 3)
        self.assertIsNone(rows[2]["queued"])
        self.assertTrue(rows[2]["stale"])
        self.assertEqual(rows[2]["opened"], ["observation"])

    def test_operator_does_not_receive_pre_gap_data(self):
        reports = []
        desk = Receiver(KEY, 0)
        for i, value in enumerate((1, None, None, 2, 3), start=1):
            packet = sign(KEY, i, reading(authority=False, rejected=value)) if value else None
            reports.append(json.dumps(desk.poll(i*5000, packet)))
        class Fake:
            def send(self, _unused):
                pass
            def read(self):
                return reports.pop(0)
        @contextmanager
        def channel(_role):
            reports.insert(0, "listening")
            yield Fake()
        fresh = iter(reading(authority=False, rejected=i) for i in (1, 2, 3))
        with patch.object(stations, "station", channel):
            view, proof = stations.watch(lambda: next(fresh), "authority")
        self.assertEqual(view["rejected"], 3)
        self.assertEqual(view["age"], 0)
        self.assertEqual(proof["age"], 10)
        self.assertEqual(reports, [])
