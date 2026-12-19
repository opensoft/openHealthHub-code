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
        self.offsets = None

    def addSuccess(self, case):
        self.successes.append(case.id())
        if case._testMethodName == "test_automated_responsive_and_unavailable_cases":
            self.offsets = case.offsets
        super().addSuccess(case)


if __name__ == "__main__":
    result = Results()
    unittest.defaultTestLoader.loadTestsFromModule(test_response).run(result)
    rotation.response_results(result.successes, sum(map(len, (result.errors, result.failures,
                              result.skipped, result.expectedFailures, result.unexpectedSuccesses))))
    import json
    print("Response offsets ms", json.dumps(rotation.response_timings(result.offsets)))
    print("Verified four automated responses")
