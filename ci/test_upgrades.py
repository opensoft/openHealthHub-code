"""Verify that all public upgrade checks run on the protected code path."""
from pathlib import Path
import unittest

import yaml


class Upgrades(unittest.TestCase):
    def test_required_job(self):
        workflow = Path(__file__).resolve().parents[1] / ".github/workflows/rust.yml"
        doc = yaml.load(workflow.read_text(), Loader=yaml.BaseLoader)
        self.assertEqual(doc["permissions"], {"contents": "read"})
        self.assertLessEqual({"pull_request", "workflow_dispatch"}, doc["on"].keys())
        self.assertIn("upgrades", doc["jobs"])
        job = doc["jobs"]["upgrades"]
        self.assertEqual(job.keys(), {"needs", "steps", "runs-on", "timeout-minutes"})
        self.assertEqual(job["needs"], "preflight")
        self.assertEqual(job["runs-on"], "ubuntu-24.04")
        checkout, suite = job["steps"]
        self.assertRegex(checkout["uses"], r"^actions/checkout@[0-9a-f]{40}$")
        self.assertEqual(checkout["with"], {"persist-credentials": "false"})
        self.assertEqual(suite.keys(), {"name", "run"})
        self.assertEqual(suite["run"], "python3 -IB -m unittest discover -s upgrades")


if __name__ == "__main__":
    unittest.main()
