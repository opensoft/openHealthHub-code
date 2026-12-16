"""Native retry timing is independent of the hub lease clock."""
import unittest


class Schedule(unittest.TestCase):
    def test_wait_for_source(self):
        import schedule
        row = ("first", 1, "ready", "retry", 162)
        self.assertEqual(schedule.remaining("first", [row], 160), 2)
        self.assertEqual(schedule.remaining("first", [row], 162), 0)

    def test_confirm_due_after_early_wake(self):
        import schedule
        samples = iter((27, 2, 1, 0))
        waits = []
        schedule.await_ready(lambda budget: next(samples), sleep=waits.append, clock=lambda: sum(waits))
        self.assertGreaterEqual(len(waits), 3)
        self.assertEqual(list(samples), [])

    def test_never_renew_a_stuck_timer(self):
        import schedule
        waits = []
        with self.assertRaises(TimeoutError):
            schedule.await_ready(lambda budget: 10, sleep=waits.append, clock=lambda: sum(waits))
        self.assertLessEqual(sum(waits), 60)

    def test_unverified_due(self):
        import schedule
        for row in (("other", 1, "ready", "retry", 10),
                    ("first", 1, "held", "retry", 10),
                    ("first", 1, "ready", "blocked", 10),
                    ("first", 2, "ready", "retry", 10),
                    ("first", 1, "ready", "retry", 1000)):
            with self.assertRaises(ValueError):
                schedule.remaining("first", [row], 10)


if __name__ == "__main__":
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    unittest.main()
