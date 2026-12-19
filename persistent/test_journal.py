"""The independent reader must survive daemon churn without reusing a result."""
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0,str(Path(__file__).resolve().parent))
from test_simulation import component


class Observer(unittest.TestCase):
    def setUp(self):
        self.r = component(self,"rotation")
        self.assertTrue(hasattr(self.r,"Journal"))
        self.key = "a"*64
        self.target = "ohh-015-writer-"+"b"*32

    def test_fresh_lock_transaction_for_every_request(self):
        io = self.r.Journal(self.target)
        self.assertIn("pg_try_advisory_lock(15015)",io.script)
        self.assertIn("encode(sha256(body)",io.script)
        self.assertIn("subprocess.run",io.script)
        self.assertNotIn(self.key,io.script)
        self.assertLess(io.script.index("for request in"),io.script.index("subprocess.run"))

    def test_no_command_or_foreign_target(self):
        for tag in (None,"qa",self.target+"-bad","ohh-015-writer-"+"x"*32):
            with self.assertRaises(ValueError):
                self.r.Journal(tag)

    def test_every_response_is_challenge_bound(self):
        journal = self.r.Journal(self.target)
        seen = []
        def reply(challenge):
            seen.append(challenge)
            return challenge+self.key.encode()+b"\n"
        with patch.object(journal,"read",side_effect=reply):
            self.assertTrue(journal.verify(self.target,self.key))
            self.assertTrue(journal.verify(self.target,self.key))
        self.assertEqual(len(set(seen)),2)
        for bad in (reply(seen[0]),b"",b"incorrect\n"):
            with patch.object(journal,"read",return_value=bad):
                with self.assertRaises(ValueError):
                    journal.verify(self.target,self.key)

    def test_mismatched_digest_holds_and_never_requeries(self):
        journal = self.r.Journal(self.target)
        with patch.object(journal,"read",side_effect=lambda c:c+b"b"*64+b"\n") as read:
            with self.assertRaises(ValueError):
                journal.verify(self.target,self.key)
            with self.assertRaises(ValueError):
                journal.verify(self.target,self.key)
            self.assertEqual(read.call_count,1)

    def test_dual_failure_preserves_original_and_trips_stop(self):
        guard = Mock()
        guard.trip.side_effect = TimeoutError
        reason = ValueError("interval-expired")
        with self.assertRaises(ExceptionGroup) as caught:
            self.r.abort(guard,reason)
        guard.trip.assert_called_once()
        self.assertEqual([type(e) for e in caught.exception.exceptions],[ValueError,TimeoutError])

    def test_no_successor_when_an_installed_trust_key_reappears(self):
        seen = set()
        rows = [{key:f"{key}-{i}" for key in self.r.TRUST} for i in (1,2,3)]
        self.r.distinct(seen,rows)
        self.assertEqual(len(seen),15)
        with self.assertRaises(ValueError):
            self.r.distinct(seen,rows)
        rows[2]["key"] = rows[0]["mapping_key"]
        empty = set()
        with self.assertRaises(ValueError):
            self.r.distinct(empty,rows)


if __name__ == "__main__":
    unittest.main()
