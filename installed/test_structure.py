"""Narrow structural checks for the installed fixture and its tests."""
import ast
from pathlib import Path
import sys
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from frappe_qualification.test_quality import branch_cost


def nodes(path, kind):
    return (n for n in ast.walk(ast.parse(path.read_text())) if isinstance(n, kind))


def method(call):
    if isinstance(call.func, ast.Attribute):
        return call.func.attr
    if isinstance(call.func, ast.Name):
        return call.func.id
    return None


class Structure(unittest.TestCase):
    def test_packet_literals(self):
        for path in HERE.glob("*.py"):
            for call in nodes(path, ast.Call):
                if method(call) == "dict" and not call.args and all(k.arg for k in call.keywords):
                    self.fail_at(path, call, "use a dictionary literal")

    def fail_at(self, path, node, message):
        with self.subTest(source=path.name, line=node.lineno):
            self.fail(message)

    def test_shared_names(self):
        for source, names in (("run.py", ("env/bin/python", "retention.py", "site.py")),
                              ("ended.py", ("START TRANSACTION READ ONLY",))):
            values = [n.value for n in nodes(HERE/source, ast.Constant)]
            for name in names:
                with self.subTest(source=source, name=name):
                    self.assertLessEqual(values.count(name), 1)

    def test_branch_budget(self):
        for source in ("run.py", "handoff.py"):
            for fn in nodes(HERE/source, ast.FunctionDef):
                with self.subTest(source=source, name=fn.name):
                    self.assertLessEqual(sum(map(branch_cost, fn.body)), 15)

    def test_exception_scope(self):
        for block in nodes(HERE/"test_sites.py", ast.With):
            calls = [item.context_expr for item in block.items]
            if any(isinstance(c, ast.Call) and method(c) == "assertRaises" for c in calls):
                with self.subTest(line=block.lineno):
                    operations = [n for stmt in block.body for n in ast.walk(stmt)
                                  if isinstance(n, ast.Call)]
                    self.assertEqual(len(operations), 1)

    def test_diagnostic_assertions(self):
        for source in ("test_sites.py", "test_installed.py"):
            for call in nodes(HERE/source, ast.Call):
                if method(call) == "assertTrue" and isinstance(call.args[0], ast.Compare):
                    self.fail_at(HERE/source, call, "use the dedicated assertion and redact input")

    def test_logging_intent(self):
        path = HERE/"siteio.py"
        lines = path.read_text().splitlines()
        for node in nodes(path, ast.Pass):
            with self.subTest(line=node.lineno):
                self.assertIn("#", lines[node.lineno - 2])

    def test_explicit_set_containment(self):
        for node in nodes(HERE/"observer.py", ast.UnaryOp):
            if isinstance(node.op, ast.Not) and isinstance(node.operand, ast.Compare):
                self.fail_at(HERE/"observer.py", node, "state the containment relation directly")

    def test_ascii_numbers(self):
        from installed.run import location
        self.assertEqual(location("handoff.py@14"), ("handoff", 14))
        self.assertEqual(location("handoff.py@١٤"), ("qualification", 0))
        for source in ("run.py", "control.py", "test_installed.py"):
            with self.subTest(source=source):
                self.assertNotIn("[0-9]", "".join(
                    str(n.value) for n in nodes(HERE/source, ast.Constant)
                    if isinstance(n.value, (str, bytes)) and "[0-9]" in str(n.value)))

    def test_private_staging(self):
        for source in ("approval.py", "site.py", "fresh.py"):
            paths = [n.value for n in nodes(HERE/source, ast.Constant)
                     if isinstance(n.value, str) and n.value.startswith("/tmp/")]
            with self.subTest(source=source):
                self.assertEqual(paths, [])


if __name__ == "__main__":
    unittest.main()
