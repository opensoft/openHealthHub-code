"""Check the private PR gate locally with the assembly's YAML interpreter."""
from pathlib import Path
import unittest

import yaml


class Workflow(unittest.TestCase):
    def test_recovery_gate(self):
        path = Path(__file__).resolve().parents[1]/".github/workflows/rust.yml"
        workflow = yaml.load(path.read_text(), Loader=yaml.BaseLoader)
        self.assertIn("pull_request", workflow["on"])
        self.assertEqual(workflow["permissions"], {"contents": "read"})
        self.assertIn("recovery", workflow["jobs"])
        job = workflow["jobs"]["recovery"]
        self.assertEqual(set(job), {"needs", "runs-on", "timeout-minutes", "steps"})
        self.assertEqual(job["needs"], "preflight")
        self.assertEqual(job["runs-on"], "ubuntu-24.04")
        checkout, *steps = job["steps"]
        self.assertRegex(checkout["uses"], r"^actions/checkout@[0-9a-f]{40}$")
        self.assertEqual(checkout["with"], {"persist-credentials": "false"})
        for step in steps:
            self.assertEqual(set(step), {"name", "run"})
        self.assertEqual([step["run"] for step in steps],
                         ["python3 -IB recovery/test_schedule.py",
                          "python3 -IB recovery/test_supervisor.py",
                          "python3 -IB recovery/test_quality.py",
                          "python3 -IB recovery/qualify.py",
                          "python3 -IB recovery/test_orphan.py"])


if __name__ == "__main__":
    unittest.main()
