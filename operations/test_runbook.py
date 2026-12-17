"""Exercise the guide as a clean operator with no cause input."""
from hashlib import sha256
from pathlib import Path
import unittest

from samples import module, reading


ROOT = Path(__file__).resolve().parent
SETUP = ("configure", "install", "start", "draft", "source", "destination",
         "publish", "exchange", "review", "backup", "watch")
PATHS = {"receipt": ("pause", "inspect", "upgrade", "restore", "rollback", "compare", "resume"),
         "authority": ("pause", "hold"),
         "storage": ("hold",),
         "service": ("restart", "pause", "hold")}


def symptoms(cause):
    changes = {"authority": {"authority": False}, "storage": {"storage": False},
               "service": {"alive": False, "storage": False}, "receipt": {"uncertain": 1}}
    if cause in ("service", "storage"):
        fields = ("authorized", "queued", "held", "uncertain", "expired", "progress")
        changes[cause].update(dict.fromkeys(fields), route="unknown")
    return reading(**changes[cause]) | {"age": 0, "stale": False}


class Manual(unittest.TestCase):
    def setUp(self):
        self.api = module(self, "procedures")
        guide = ROOT/"operator.md"
        self.assertTrue(guide.is_file())
        self.data = guide.read_bytes()
        self.book = self.api.parse(self.data)

    def test_complete_ordered_runbook(self):
        commands = set(SETUP) | {"dispose"}
        for path in PATHS.values():
            commands.update(path)
        self.assertEqual(set(self.book), commands)
        for row in self.book.values():
            self.assertEqual(len(row), 7)
            self.assertTrue(all(str(field).strip() for field in row))
        self.assertEqual(self.book["source"][0], "Chart")
        self.assertEqual(self.book["destination"][0], "Practice")
        self.assertNotEqual(self.book["publish"][0], self.book["draft"][0])
        self.assertNotEqual(self.book["review"][0], self.book["publish"][0])

    def test_unsafe_or_missing_guidance_rejected_before_action(self):
        import unittest.mock
        for other in (self.data[:-80], self.data+b"\nuse repo path or admin override",
                      self.data.replace(b"Chart", b"Clinical root"), b""):
            with self.subTest(size=len(other)):
                issue = unittest.mock.Mock()
                with self.assertRaises(ValueError):
                    self.api.follow(other, issue)
                issue.assert_not_called()

    def test_independent_diagnosis(self):
        for cause, steps in PATHS.items():
            seen = []
            def issue(action):
                seen.append(action)
                return symptoms(cause) if action == "watch" else "verified"
            self.assertEqual(self.api.follow(self.data, issue), cause)
            self.assertEqual(tuple(seen), SETUP+steps+("dispose",))

    def test_missed_fault_or_skipped_action(self):
        for missing in SETUP:
            actions = []
            def issue(action):
                actions.append(action)
                if action == missing:
                    return None
                return symptoms("storage") if action == "watch" else "verified"
            with self.assertRaises(ValueError):
                self.api.follow(self.data, issue)
            self.assertEqual(actions[-1], missing)

    def test_uncertain_data_cannot_release(self):
        for value in ({"stale": True}, {"age": 5}, {"storage": None}, {"alive": 1},
                      {"authority": False}, {"uncertain": 0}, {"foreign": "sensitive"}):
            candidate = symptoms("receipt") | value
            with self.subTest(field=next(iter(value))), self.assertRaises(ValueError):
                self.api.diagnose(candidate)

    def test_guide_has_independent_pin(self):
        self.assertEqual(sha256(self.data).hexdigest(), self.api.GUIDE)


    def test_contradictory_fresh_results_stop_before_action(self):
        for cause, changes in (("service", {"authorized": 1}),
                               ("receipt", {"authorized": 1}),
                               ("receipt", {"route": "disabled"}),
                               ("storage", {"route": "active", "queued": 0}),
                               ("authority", {"route": "idle", "queued": 1}),
                               ("service", {"disposal": "verified"})):
            actions = []
            def issue(step):
                actions.append(step)
                return symptoms(cause) | changes if step == "watch" else "verified"
            with self.subTest(cause=cause, changes=changes), self.assertRaises(ValueError):
                self.api.follow(self.data, issue)
            self.assertEqual(actions[-1], "watch")
