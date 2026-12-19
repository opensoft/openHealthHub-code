"""Bounded child entry for the four separate automated response checks."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from persistent import rotation, test_response


class Results(unittest.TestResult):
    def __init__(self):
        super().__init__()
        self.successes = []

    def addSuccess(self, case):
        self.successes.append(case.id())
        super().addSuccess(case)


if __name__ == "__main__":
    result = Results()
    unittest.defaultTestLoader.loadTestsFromModule(test_response).run(result)
    rotation.response_results(result.successes, sum(map(len, (result.errors, result.failures,
                              result.skipped, result.expectedFailures, result.unexpectedSuccesses))))
    print("Verified four automated responses")
