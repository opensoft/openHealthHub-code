"""Failure to discard host staging always overrides a candidate result."""
from contextlib import contextmanager
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import intake


class Stage(unittest.TestCase):
    def refuse_failed_exit(self, status, output):
        with tempfile.TemporaryDirectory() as temp:
            @contextmanager
            def failed_cleanup(**_options):
                try:
                    yield temp
                finally:
                    raise OSError("private-marker")
            approval = {"digest": "7"*64, "signer": "4"*64}
            source = "3"*40
            launcher = intake.digest(Path(intake.__file__).read_bytes())
            files = {name: b"test" for name in intake.MEMBERS}
            files[intake.OPS+"intake.py"] = Path(intake.__file__).read_bytes()
            meta = intake.describe(source, files)
            guide = meta["digests"][intake.GUIDE]
            record = {"approval": approval, "proof": {}, "guide": guide, "launcher": launcher}
            identity = dict(approval, launcher=launcher, guide=guide, source=source,
                            manifest=intake.digest(intake.canonical(meta)))
            result = SimpleNamespace(returncode=status, stderr=b"",
                                     stdout=output or intake.canonical({"identity": identity}))
            with patch("intake.tempfile.TemporaryDirectory", failed_cleanup), \
                 patch("intake.staging_parent", return_value=Path(temp)), \
                 patch("intake.archive", return_value=b"archive"), \
                 patch("intake.opened", return_value=(meta, files)), \
                 patch("intake.subprocess.run", return_value=result) as child:
                with self.assertRaises(intake.CleanupHeld) as caught:
                    intake.launch("/peers", record)
                self.assertEqual(str(caught.exception), "cleanup")
                child.assert_called_once()

    def test_cleanup_failure_after_child_success(self):
        self.refuse_failed_exit(0, None)

    def test_cleanup_failure_after_child_cleanup_fault(self):
        self.refuse_failed_exit(2, b"cleanup\n")
