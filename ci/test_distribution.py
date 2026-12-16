"""Check the required private code gate locally with the assembly's YAML parser."""
from pathlib import Path
import unittest

import yaml


class DistributionGate(unittest.TestCase):
    def test_read_only_public_checks(self):
        doc = Path(__file__).resolve().parents[1]/".github/workflows/rust.yml"
        workflow = yaml.load(doc.read_text(), Loader=yaml.BaseLoader)
        self.assertEqual(workflow["permissions"], {"contents": "read"})
        self.assertLessEqual({"pull_request", "workflow_dispatch"}, set(workflow["on"]))
        jobs = workflow["jobs"]
        self.assertIn("distribution", jobs)
        job = jobs["distribution"]
        self.assertEqual(set(job), {"needs", "runs-on", "timeout-minutes", "steps"})
        self.assertEqual(job["needs"], "preflight")
        self.assertEqual(job["runs-on"], "ubuntu-24.04")
        checkout, checks = job["steps"]
        self.assertRegex(checkout["uses"], r"^actions/checkout@[0-9a-f]{40}$")
        self.assertEqual(checkout["with"], {"persist-credentials": "false"})
        self.assertEqual(set(checks), {"name", "run"})
        self.assertEqual(checks["run"], "python3 -IB -m unittest discover -s distribution")


if __name__ == "__main__":
    unittest.main()
