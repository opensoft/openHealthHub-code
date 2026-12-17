"""Retain focused assertions and the review limits used for the earlier release."""
import ast
from pathlib import Path
import unittest


def calls():
    for path in Path(__file__).parent.glob("*.py"):
        for node in ast.walk(ast.parse(path.read_bytes())):
            yield path.name, node


class Quality(unittest.TestCase):
    def test_no_ambiguous_refusal(self):
        for name, block in calls():
            if not isinstance(block, ast.With):
                continue
            tests = [i.context_expr for i in block.items if isinstance(i.context_expr, ast.Call)]
            if any(getattr(t.func, "attr", "").startswith("assertRaises") for t in tests):
                expressions = [c for s in block.body for c in ast.walk(s) if isinstance(c, ast.Call)]
                with self.subTest(file=name, line=block.lineno):
                    self.assertEqual(len(expressions), 1)

    def test_comparison_and_object_literals(self):
        for name, node in calls():
            if not isinstance(node, ast.Call):
                continue
            with self.subTest(file=name, line=node.lineno):
                if getattr(node.func, "id", "") == "dict":
                    self.assertTrue(node.args or not node.keywords)
                if getattr(node.func, "attr", "") == "assertTrue":
                    self.assertNotIsInstance(node.args[0], ast.Compare)

    def test_monitor_parameters(self):
        for name, node in calls():
            if isinstance(node, ast.FunctionDef):
                with self.subTest(file=name, line=node.lineno):
                    self.assertLessEqual(len(node.args.args), 7)

    def test_repeated_bundle_members(self):
        for member in ("approval.json", "intake.py", "operations.tar"):
            instances = [n for name, n in calls() if name == "bundle.py"
                         and isinstance(n, ast.Constant) and n.value == member]
            with self.subTest(member=member):
                self.assertLess(len(instances), 3)

    def test_unexpected_profile_order_fails_closed(self):
        import stations
        self.assertTrue(hasattr(stations, "profile"))
        with self.assertRaises(ValueError):
            stations.profile(["docker", "run", "--tmpfs", "unexpected", "--network=none"])
