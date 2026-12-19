"""Probe overhead must not displace a fresh journal or terminal measurement."""
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0,str(Path(__file__).resolve().parent))
from test_simulation import component


class Terminal(unittest.TestCase):
    def setUp(self):
        self.r = component(self,"rotation")

    def test_all_read_requests_precede_collection(self):
        self.assertTrue(hasattr(self.r.Warm,"read_group"))
        peer = object.__new__(self.r.Warm)
        peer.sites = list(range(6))
        sites = self.r.q.sites
        pending = []
        def send(p,body):
            self.assertEqual(body,{"action":"ledger"})
            pending.append(p)
        def receive(p,limit):
            self.assertEqual(pending,peer.sites)
            return {str(p):p}
        with patch.object(sites.launcher,"send",side_effect=send), \
                patch.object(sites,"receive",side_effect=receive):
            self.assertEqual(peer.ledgers(),[{"0":0,"1":1},{"2":2,"3":3},{"4":4,"5":5}])

    def test_read_group_cannot_send_an_effect_or_omit_a_peer(self):
        self.assertTrue(hasattr(self.r.Warm,"read_group"))
        peer = object.__new__(self.r.Warm)
        peer.sites = list(range(6))
        with patch.object(self.r.q.sites.launcher,"send") as send:
            for operation in ("start","receive","sign","resolve"):
                with self.assertRaises(ValueError):
                    peer.read_group(operation)
            peer.sites[0] = peer.sites[1]
            with self.assertRaises(ValueError):
                peer.ledgers()
            send.assert_not_called()

    def test_independent_preselection_does_not_take_an_early_sample(self):
        self.assertTrue(hasattr(self.r,"Terminal"))
        script = self.r.Terminal.script
        self.assertLess(script.index("readline"),script.index("memory.peak"))
        self.assertLess(script.index("readline"),script.index("memory.events"))
        self.assertIn("oom",script)
        self.assertIn("max",script)

    def test_malformed_replayed_or_unsolicited_peaks_fail(self):
        self.assertTrue(hasattr(self.r,"Terminal"))
        read = self.r.Terminal.parse
        challenge = b"a"*32
        self.assertEqual(read(challenge,challenge+b" 32 0 0\n"), (32,0,0))
        for value in (b"",b"b"*32+b" 32 0 0\n",challenge+b" 32 0 0",challenge+b" 32 0 0 0\n",
                      challenge+b" 1 -1 0\n",challenge+b" 0 0 0\n"):
            with self.assertRaises(ValueError):
                read(challenge,value)

    def test_no_terminal_query_when_channel_is_missing(self):
        self.assertTrue(hasattr(self.r,"Terminal"))
        for names in ([], ["missing"]*7):
            with self.assertRaises(ValueError):
                self.r.Terminal(names)

    def test_all_seven_current_channels_required(self):
        self.assertTrue(hasattr(self.r,"Terminal"))
        r = self.r
        c = object.__new__(r.Segment)
        c.reader,c.channels = Mock(),Mock()
        c.names = list("1234567")
        c.channels.read.side_effect = lambda site:(123,0,0)
        with patch.object(r,"peak",side_effect=AssertionError("late launch")):
            c.terminal_peak()
        self.assertEqual(c.memory,861)
        self.assertEqual(c.channels.read.call_count,7)
        c.channels.read.side_effect = lambda site:(123,0,int(site=="4"))
        with self.assertRaises(ValueError):
            c.terminal_peak()


if __name__ == "__main__":
    unittest.main()
