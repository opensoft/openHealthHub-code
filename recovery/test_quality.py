"""Narrow regression checks for the recovery launcher and its observers."""
import ast
from pathlib import Path
import sys
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from installed.test_structure import branch_cost, method, nodes


class RecoveryQuality(unittest.TestCase):
    def test_diagnostic_booleans(self):
        for name in ("test_lifetime.py", "test_orphan.py"):
            for call in nodes(HERE/name, ast.Call):
                if method(call) == "assertEqual" and len(call.args) >= 2:
                    with self.subTest(source=name, line=call.lineno):
                        self.assertFalse(isinstance(call.args[1], ast.Constant)
                                         and isinstance(call.args[1].value, bool))

    def test_shared_entrypoint(self):
        values = [n.value for n in nodes(HERE/"qualify.py", ast.Constant)]
        self.assertEqual(values.count("check.py"), 1)

    def test_explicit_packet_fields(self):
        for name in ("probe.py", "guarded.py", "check.py", "rehearse.py"):
            for call in nodes(HERE/name, ast.Call):
                if method(call) == "dict" and not call.args:
                    with self.subTest(source=name, line=call.lineno):
                        self.assertFalse(all(k.arg for k in call.keywords))

    def test_stage_only_under_private_parent(self):
        for name in ("probe.py", "orphan.py"):
            for value in nodes(HERE/name, ast.Constant):
                if isinstance(value.value, str):
                    with self.subTest(source=name, line=value.lineno):
                        self.assertNotIn("/tmp", value.value)

    def test_boundary_does_not_swallow_process_exit(self):
        for clause in nodes(HERE/"guarded.py", ast.ExceptHandler):
            self.assertNotEqual(getattr(clause.type, "id", None), "BaseException")

    def test_command_branch_budget(self):
        for path in HERE.glob("*.py"):
            for fn in nodes(path, ast.FunctionDef):
                with self.subTest(source=path.name, name=fn.name):
                    self.assertLessEqual(sum(map(branch_cost, fn.body)), 15)


if __name__ == "__main__":
    unittest.main()
