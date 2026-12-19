"""Local host adapter tests. Never prompt or claim a live grant."""
from importlib import util
from pathlib import Path
import sys
import subprocess
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))


class LocalProfilePair(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(util.find_spec("persistent.profile_contact"))
        from persistent import profile_contact
        self.desk = profile_contact

    def test_untrusted_input_refused(self):
        for scope in (None, "0"*64, "wrong", "a"*64+"\n"):
            with self.assertRaises(ValueError):
                self.desk.program(scope)
        with patch.object(self.desk,"SCRIPT_HASH","0"*64):
            with self.assertRaises(ValueError):
                self.desk.program("b"*64)
        with patch.object(self.desk,"NODE_HASH","0"*64):
            with self.assertRaises(ValueError):
                self.desk.program("b"*64)

    def test_launch_rejects_other_origins_and_other_scopes(self):
        scope="c"*64
        good="Eagle contact http://127.0.0.1:53243/ "+scope[:12]
        self.assertEqual(self.desk.local_address(good,scope),"http://127.0.0.1:53243/")
        for value in (good.replace("127.0.0.1","0.0.0.0"),good.replace("53243","69999"),
                      good.replace("53243","80"),good+" data",good.replace("cccc","dddd")):
            self.assertRaises(ValueError,self.desk.local_address,value,scope)

    def test_closure_and_receipts_are_both_required(self):
        clean={"contacts": 3,"overlap": True,"attendance": False,"grants": 0,"qualification_seconds": 0}
        self.assertTrue(self.desk.checked(0,clean))
        for change in ({"contacts":2},{"grants":1},{"attendance":True},{"qualification_seconds":1},
                       {"overlap":1},{"unexpected":"raw"},{"grants":False}):
            self.assertRaises(ValueError,self.desk.checked,0,clean|change)
        self.assertRaises(ValueError,self.desk.checked,1,clean)

    def test_closed_before_verification_never_produces_credit(self):
        self.assertTrue(self.desk.program("a"*64).endswith(b'")\n'))
        with patch.object(self.desk, "program", side_effect=ValueError("prepared")) as prepare:
            self.assertRaisesRegex(ValueError, "retired", self.desk.run, "a"*64)
            prepare.assert_not_called()

if __name__=="__main__":
    unittest.main()
