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
        def wait(seconds):
            clock.read.return_value += round(seconds*1000)
        with patch.object(clock, "read", return_value=0) as elapsed, patch("receiver.time.sleep", wait), \
             patch("receiver.select.select", return_value=([0], [], [])), \
             patch("receiver.os.read", side_effect=[sign(KEY, 0, reading()).hex().encode()+b"\n",
                                                    b"", b""]) as reads:
            rows = []
            receiver.sample(KEY, clock, rows.append, 3)
        self.assertEqual(elapsed.return_value, 15000)
        self.assertLessEqual(reads.call_count, 3)
        self.assertIsNone(rows[2]["queued"])
        self.assertTrue(rows[2]["stale"])
        self.assertEqual(rows[2]["opened"], ["observation"])

    def test_operator_does_not_receive_pre_gap_data(self):
        self.rehearsal(0)

    def test_teardown_cannot_make_the_final_observation_stale(self):
        with self.assertRaises(ValueError):
            self.rehearsal(11)

    def rehearsal(self, delay):
        elapsed = [0]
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
            elapsed[0] += delay
        def mock_time():
            return elapsed[0]
        fresh = iter(reading(authority=False, rejected=i) for i in (1, 2, 3))
        with patch.object(stations, "station", channel), \
             patch("stations.time.monotonic", side_effect=mock_time):
            view, proof = stations.watch(fresh.__next__, "authority")
        self.assertEqual(view["rejected"], 3)
        self.assertEqual(view["age"], 0)
        self.assertEqual(proof["age"], 10)
        self.assertEqual(reports, [])
