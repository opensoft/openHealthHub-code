"""Structural regression checks for the local review findings."""
import ast
from pathlib import Path
import unittest

HERE = Path(__file__).resolve().parent


def trees():
    for path in sorted(HERE.glob("*.py")):
        yield path.name, ast.parse(path.read_bytes())


def assertions(block):
    for item in block.items:
        call = item.context_expr
        if isinstance(call, ast.Call) and getattr(call.func, "attr", "").startswith("assertRaises"):
            yield call


class Review(unittest.TestCase):
    def test_exception_is_narrow(self):
        for name, tree in trees():
            for node in ast.walk(tree):
                if not isinstance(node, ast.With) or not any(assertions(node)):
                    continue
                calls = [call for stmt in node.body for call in ast.walk(stmt) if isinstance(call, ast.Call)]
                with self.subTest(path=name, line=node.lineno):
                    self.assertEqual(len(calls), 1)

    def test_precise_assertions(self):
        for name, tree in trees():
            for node in ast.walk(tree):
                if isinstance(node, ast.Call) and getattr(node.func, "attr", "") == "assertTrue":
                    with self.subTest(path=name, line=node.lineno):
                        self.assertNotIsInstance(node.args[0], ast.Compare)

    def test_packet_literals(self):
        for name, tree in trees():
            for node in ast.walk(tree):
                if isinstance(node, ast.Call) and getattr(node.func, "id", "") == "dict":
                    with self.subTest(path=name, line=node.lineno):
                        self.assertTrue(node.args or not node.keywords)

    def test_avoids_repeated_return_path(self):
        for name, tree in trees():
            count = sum(isinstance(node, ast.Constant) and node.value == "return-intent"
                        for node in ast.walk(tree))
            with self.subTest(path=name):
                self.assertLess(count, 3)

    def test_decimal_fields(self):
        self.assertNotIn("[0-9]", (HERE/"migration.py").read_text())

    def test_small_interfaces(self):
        for name, tree in trees():
            for node in ast.walk(tree):
                if isinstance(node, ast.FunctionDef):
                    with self.subTest(path=name, line=node.lineno):
                        self.assertLessEqual(len(node.args.args), 7)
