"""Collect redacted acceptance results inside the disposable runtime."""
import json
import re
import subprocess
import sys
import unittest

import probe


class Results(unittest.TestResult):
    def __init__(self):
        super().__init__()
        self.failed = []

    def record(self, test, err):
        trace = err[2]
        line = 0
        while trace:
            if trace.tb_frame.f_code.co_filename.startswith("/tmp/source/"):
                line = trace.tb_lineno
            trace = trace.tb_next
        name = test.id().split(".")[-1].split(" ")[0]
        if not re.fullmatch("test_[a-z_]{1,68}", name):
            name = "test_recovery"
        kind = "assertion" if err[0] == AssertionError else "exception"
        self.failed.append([name, kind if probe.RUNNER.is_file() else "missing", line])

    def addError(self, test, err):
        self.record(test, err)

    def addFailure(self, test, err):
        self.record(test, err)

    def addSubTest(self, test, subtest, err):
        if err:
            self.record(test, err)


subprocess.run([sys.executable, "-IB", "/retention.py"], check=True, stdout=subprocess.DEVNULL)
probe.database()
try:
    suite = unittest.defaultTestLoader.discover("/tmp/source")
    result = Results()
    suite.run(result)
    probe.check(not result.skipped and not result.unexpectedSuccesses and not result.expectedFailures)
    print(json.dumps({"count": result.testsRun, "failed": result.failed}))
finally:
    probe.pg("stop")
