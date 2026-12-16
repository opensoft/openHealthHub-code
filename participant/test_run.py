"""Entry, exact accounting and disposal are independent of participant replies."""
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))


class Launcher(unittest.TestCase):
    def setUp(self):
        self.assertTrue((HERE / "run.py").is_file(), "missing participant launcher")
        import run
        self.runner = run

    def test_refuse_arguments(self):
        with patch.object(sys, "argv", ["run.py", "source"]), self.assertRaises(ValueError):
            self.runner.main()

    def test_missing_duplicate_extra_and_unsafe_results(self):
        names = sorted(self.runner.CASES)
        self.assertGreater(len(names), 0)
        data = (" ".join(names) + "\n").encode()
        self.assertTrue(self.runner.complete(data))
        for bad in [data[:-2], data+data, b"unsafe\n"+data, b"", data+b"extra",
                    data.replace(names[0].encode(), names[1].encode())]:
            self.assertFalse(self.runner.complete(bad))

    def test_no_external_source(self):
        with self.assertRaises(ValueError):
            self.runner.read(HERE.parent / "tests/pilot.py")

    def test_removal_on_failure(self):
        from subprocess import TimeoutExpired
        with patch.object(self.runner.sp, "run", side_effect=TimeoutExpired("child", 20)), \
                patch.object(self.runner, "removed") as cleanup:
            with self.assertRaises(TimeoutExpired):
                self.runner.execute("image", b"")
            cleanup.assert_called_once()


if __name__ == "__main__":
    unittest.main()
