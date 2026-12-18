"""Keep a bounded failure reason without printing clocks, inputs or exception text."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from persistent.simulation import Origin


class ClockProof(unittest.TestCase):
    def reject(self, raw, utc, gap, reason):
        clock = Origin(0, 0, 0)
        clock.inspect(900, 900, 0)
        with self.assertRaisesRegex(ValueError, "^"+reason+"$"):
            clock.inspect(raw, utc, gap)
        self.assertEqual(clock.fault, reason)
        with self.assertRaises(ValueError):
            clock.inspect(3000, 3000, 0)
        self.assertEqual(clock.fault, reason)

    def test_observed_utc_rollback(self):
        self.reject(1000, 488, 0, "utc-reversal")

    def test_raw_rollback(self):
        self.reject(899, 1000, 0, "monotonic-reversal")

    def test_suspension(self):
        self.reject(1000, 1000, 11, "suspend-gap")

    def test_excessive_utc_drift(self):
        self.reject(1000, 2001, 0, "utc-drift")

    def test_missing_sample(self):
        self.reject(1000, True, 0, "invalid-clock")


if __name__ == "__main__":
    unittest.main()
