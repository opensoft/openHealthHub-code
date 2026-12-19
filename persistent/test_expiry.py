"""Real elapsed copy lifetime and independently observed removal."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_simulation import component


class Deadline(unittest.TestCase):
    def setUp(self):
        self.x = component(self, "expiry")

    def test_target_close_sends_eof_before_waiting(self):
        from unittest.mock import Mock
        proc = Mock()
        proc.stdin.write.return_value = 6
        proc.wait.side_effect = lambda **kw: 0 if proc.stdin.close.called else 1
        self.assertTrue(hasattr(self.x, "finish_probe"))
        self.x.finish_probe(proc)
        proc.stdin.write.assert_called_once_with(b"close\n")
        proc.wait.assert_called_once()

    def test_only_earlier_elapsed_cutoffs(self):
        for name,limit in (("ledger",86400000),("export",2592000000)):
            for bad in (True, 0, -1, limit+1, 1.0):
                with self.assertRaises(ValueError):
                    self.x.lifetime(name, 100, bad)
            self.assertEqual(self.x.lifetime(name, 100, limit),100+limit)

    def test_restore_cannot_refresh_oldest_deadline(self):
        book = self.x.inventory(100,200,300)
        self.assertEqual({book.deadline(k) for k in ("ledger","backup","replica","restore",
                                                      "credential","key")},{100+self.x.DATA})
        self.assertEqual(book.deadline("export"),100+self.x.EXPORT)
        with self.assertRaises(ValueError):
            self.x.inventory(100,200,100+self.x.DATA)

    def test_missing_receipt_or_surviving_copy_fails(self):
        for wrong in ([], ["ledger"], ["export","backup"]):
            with self.assertRaises(ValueError):
                self.x.verify(10,10+self.x.DATA,wrong,False)
        self.x.verify(10,10+self.x.DATA,["export"],False)
        with self.assertRaises(ValueError):
            self.x.verify(10,10+self.x.EXPORT,["export"],True)
        self.x.verify(10,10+self.x.EXPORT,[],True)

    def test_before_expiry_cannot_prove_boundary(self):
        for final,delta,files in ((False,self.x.DATA,["export"]),(True,self.x.EXPORT,[])):
            for ts in (0,10+delta-1,10+delta+1000):
                with self.assertRaises(ValueError):
                    self.x.verify(10,ts,files,final)

    def test_abandonment_needs_early_stop_and_dual_absence(self):
        for args in ((0,False,True),(137,True,True),(137,False,False)):
            with self.assertRaises(ValueError):
                self.x.ceased(*args,100,200)
        with self.assertRaises(ValueError):
            self.x.ceased(137,False,True,100,30100)
        self.x.ceased(137,False,True,100,500)


if __name__ == "__main__":
    unittest.main()
