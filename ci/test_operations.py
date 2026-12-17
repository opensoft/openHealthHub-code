"""Verify that public qualification cannot disappear behind a conditional."""
from pathlib import Path
import unittest

import yaml


class Operations(unittest.TestCase):
    def test_operations_job(self):
        file = Path(__file__).resolve().parents[1]/".github/workflows/rust.yml"
        workflow = yaml.load(file.read_text(), Loader=yaml.BaseLoader)
        self.assertEqual(workflow["permissions"], {"contents": "read"})
        self.assertEqual(workflow["on"]["pull_request"], "")
        self.assertIn("operations", workflow["jobs"])
        job = workflow["jobs"]["operations"]
        self.assertEqual(job.keys(), {"needs", "runs-on", "timeout-minutes", "steps"})
        self.assertEqual((job["needs"], job["runs-on"]), ("preflight", "ubuntu-24.04"))
        checkout, check, cases = job["steps"]
        self.assertEqual(checkout, {"uses": "actions/checkout@11d5960a326750d5838078e36cf38b85af677262",
                                    "with": {"persist-credentials": "false"}})
        for step, command in ((check, "ci/test_operations.py"),
                              (cases, "-m unittest discover -s operations")):
            self.assertEqual(step.keys(), {"name", "run"})
            self.assertEqual(step["run"], "python3 -IB "+command)


if __name__ == "__main__":
    unittest.main()
