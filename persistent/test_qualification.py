"""The synthetic evidence runner must reject incomplete or substituted results."""
import unittest
from pathlib import Path
import runpy

RUNNER = Path(__file__).with_name("qualify.py")


class Qualification(unittest.TestCase):
    def setUp(self):
        self.assertTrue(RUNNER.is_file(), "missing repeatable 015 harness")
        self.api = runpy.run_path(str(RUNNER))

    def test_exact_results(self):
        check = self.api["check_result"]
        check("fast", [17, 0, 0, 0])
        for altered in ([15, 0, 0, 0], [18, 0, 0, 0], [17, 1, 0, 0],
                        [17, 0, 1, 0], [17, 0, 0, 1], [17, False, 0, 0]):
            with self.assertRaises(ValueError):
                check("fast", altered)

    def test_each_installed_drill_required_once(self):
        check = self.api["check_cases"]
        cases = ["test_native_commit_and_fresh_review", "test_native_lost_reply",
                 "test_native_revoke_during_prepare"]
        check(cases)
        for invalid in (cases[:-1], cases + cases[:1], cases[:-1] + ["unverified"]):
            with self.assertRaises(ValueError):
                check(invalid)


if __name__ == "__main__":
    unittest.main()
