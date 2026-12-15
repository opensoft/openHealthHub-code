"""Local regression checks for the 007 maintainability findings."""
import ast
from pathlib import Path
import shlex
import unittest

HERE = Path(__file__).resolve().parent
APP = HERE.parent / "exchange_admin/exchange_admin"
LAUNCHER = HERE / "run.py"
RECIPE = (HERE / "Dockerfile").read_text()


def branch_cost(node, depth=0):
    """Count nested decisions and logical runs used in these four functions.

    This narrow regression metric is not a replacement for hosted analysis.
    """
    if isinstance(node, ast.If):
        cost = 1 + depth + branch_cost(node.test, depth)
        cost += sum(branch_cost(child, depth + 1) for child in node.body)
        if len(node.orelse) == 1 and isinstance(node.orelse[0], ast.If):
            return cost + branch_cost(node.orelse[0], depth) - depth
        if node.orelse:
            cost += 1 + sum(branch_cost(child, depth + 1) for child in node.orelse)
        return cost
    cost = int(isinstance(node, ast.BoolOp))
    if isinstance(node, (ast.For, ast.While, ast.IfExp, ast.ExceptHandler)):
        cost += 1 + depth
        depth += 1
    elif isinstance(node, ast.FunctionDef):
        depth += 1
    return cost + sum(branch_cost(child, depth) for child in ast.iter_child_nodes(node))


class Quality(unittest.TestCase):
    def check_budget(self, path, name):
        functions = {n.name: n for n in ast.parse(path.read_text()).body
                     if isinstance(n, ast.FunctionDef)}
        score = sum(branch_cost(stmt) for stmt in functions[name].body)
        self.assertLessEqual(score, 15, name)

    def test_single_call_in_exception_assertions(self):
        tree = ast.parse((HERE / "test_run.py").read_text())
        for node in ast.walk(tree):
            if not isinstance(node, ast.With):
                continue
            condition = node.items[0].context_expr
            if not isinstance(condition, ast.Call) or not isinstance(condition.func, ast.Attribute):
                continue
            if condition.func.attr in ("assertRaises", "assertRaisesRegex"):
                with self.subTest(line=node.lineno):
                    calls = [child for stmt in node.body for child in ast.walk(stmt)
                             if isinstance(child, ast.Call)]
                    self.assertEqual(len(calls), 1)

    def test_cleanup(self):
        self.check_budget(LAUNCHER, "cleanup")

    def test_main(self):
        self.check_budget(LAUNCHER, "main")

    def test_submit(self):
        self.check_budget(APP / "api.py", "submit")

    def test_protect(self):
        self.check_budget(APP / "session.py", "protect")

    def check_single_literal(self, name, source=LAUNCHER):
        literals = [node.value for node in ast.walk(ast.parse(source.read_text()))
                    if isinstance(node, ast.Constant)]
        self.assertEqual(literals.count(name), 1, name)

    def test_site_entrypoint(self):
        self.check_single_literal("site.py")

    def test_controller_entrypoint(self):
        self.check_single_literal("controller.py")

    def test_worker_record_path(self):
        self.check_single_literal("/tmp/workers", HERE / "site.py")

    def test_install_line_length(self):
        self.assertLessEqual(max(map(len, RECIPE.splitlines())), 120)

    def test_dependency_order_and_membership(self):
        command = RECIPE.replace("\\\n", " ").split("--no-install-recommends", 1)[1]
        packages = shlex.split(command.split(">", 1)[0])
        self.assertEqual(packages, ["mariadb-client-core", "mariadb-server-core", "redis-server"])


if __name__ == "__main__":
    unittest.main()
