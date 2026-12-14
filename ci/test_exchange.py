"""The private mode must reject drift before either service suite is launched."""
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests"))
import run_exchange as runner


class Order(unittest.TestCase):
    def test_bad_archive_precedes_first_test(self):
        with TemporaryDirectory() as path, patch.object(sys, "argv", ["runner", "native"]):
            with patch.object(runner, "run") as run, \
                 patch.object(runner, "TemporaryDirectory") as temporary, \
                 patch.object(runner.tarfile, "open", side_effect=ValueError("bad archive")):
                temporary.return_value.__enter__.return_value = path
                with self.assertRaises(ValueError):
                    runner.main()
                run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
