"""Controller for the no-network, unprivileged target container only."""
import io
import json
import os
from pathlib import Path
import sys
import tarfile
import traceback
import unittest
from hashlib import sha256

ROOT = Path("/run/openhealthhub")
SOURCE = Path("/tmp/source")


def unpack(length, expected):
    data = sys.stdin.buffer.read(length)
    if sha256(data).hexdigest() != expected:
        raise ValueError("target inputs")
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
        for member in archive:
            parent = ROOT if member.name == "persistent" else SOURCE
            path = parent / member.name
            if not member.isfile() or path.resolve() != path or not path.is_relative_to(parent):
                raise ValueError("unexpected member")
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("xb") as stream:
                stream.write(archive.extractfile(member).read())
            path.chmod(0o700 if parent == ROOT else 0o400)


class Results(unittest.TestResult):
    def __init__(self):
        super().__init__()
        self.successes = []
        self.stop_offsets = None

    def addSuccess(self, case):
        self.successes.append(case.id())
        if case._testMethodName == "test_real_escalation_and_independent_stop":
            self.stop_offsets = case.stop_offsets
        super().addSuccess(case)

    def record(self, case, error):
        frames = traceback.extract_tb(error[-1])[-5:]
        # Never render an assertion, exception text or peer message.
        positions = [(Path(f.filename).name, f.lineno) for f in frames]
        print(json.dumps({"failed": case._testMethodName, "at": positions}), flush=True)

    def addError(self, case, error):
        self.record(case, error)
        super().addError(case, error)

    def addFailure(self, case, error):
        self.record(case, error)
        super().addFailure(case, error)


def suite(group):
    from test_exchange import Writer
    from native_case import Native
    loader = unittest.defaultTestLoader
    if group.startswith("test_native_"):
        return unittest.TestSuite([Native(group)])
    if group == "trial_signer":
        return loader.loadTestsFromName("test_trial_signer")
    if group == "evidence":
        return loader.loadTestsFromNames(["test_endurance", "test_readiness", "test_recovery", "test_continuity"])
    if group == "controls":
        return loader.loadTestsFromNames(["test_profile", "test_custody", "test_roster"])
    slow = {"test_real_escalation_and_independent_stop": "stop",
            "test_real_deadline_cannot_be_renewed_by_restart": "deadline",
            "test_explicit_absence_backoff_and_three_attempts": "retry"}
    return unittest.TestSuite(test for test in loader.loadTestsFromTestCase(Writer)
                              if slow.get(test._testMethodName, "fast") == group)


def exercise(group, length, expected):
    os.umask(0o077)
    os.environ["PATH"] = "/usr/lib/postgresql/15/bin:/usr/bin:/bin"
    SOURCE.mkdir(mode=0o700)
    unpack(length, expected)
    os.chdir(SOURCE)
    sys.path[:0] = [str(SOURCE / "code/persistent"), str(SOURCE)]
    import probe
    # The original probe uses /tmp/source/data. Keep this database in the
    # larger private executable tmpfs while retaining the inherited socket.
    probe.DATA = ROOT / "pg"
    probe.database()
    try:
        result = Results()
        suite(group).run(result)
        counts = [result.testsRun, len(result.failures), len(result.errors), len(result.skipped)]
    finally:
        probe.pg("stop")
    print(json.dumps({"group": group, "counts": counts, "successes": result.successes,
                      "stop_ms": result.stop_offsets,
                      "exceptional": len(result.expectedFailures)+len(result.unexpectedSuccesses)}),
          flush=True)
