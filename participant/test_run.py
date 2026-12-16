"""Entry, exact accounting and disposal are independent of participant replies."""
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))


class Launcher(unittest.TestCase):
    def setUp(self):
        self.assertTrue((HERE / "run.py").is_file(), "missing participant launcher")
        import run
        self.runner = run

    def test_refuse_arguments(self):
        with patch.object(sys, "argv", ["run.py", "source"]), self.assertRaises(ValueError):
            self.runner.main()

    def test_missing_duplicate_extra_and_unsafe_results(self):
        names = sorted(self.runner.CASES)
        self.assertGreater(len(names), 0)
        data = (" ".join(names) + "\n").encode()
        self.assertTrue(self.runner.complete(data))
        for bad in [data[:-2], data+data, b"unsafe\n"+data, b"", data+b"extra",
                    data.replace(names[0].encode(), names[1].encode())]:
            self.assertFalse(self.runner.complete(bad))

    def test_no_external_source(self):
        with self.assertRaises(ValueError):
            self.runner.read(HERE.parent / "tests/pilot.py")

    def test_removal_on_failure(self):
        from subprocess import TimeoutExpired
        with patch.object(self.runner.sp, "run", side_effect=TimeoutExpired("child", 20)), \
                patch.object(self.runner, "removed") as cleanup:
            with self.assertRaises(TimeoutExpired):
                self.runner.execute("image", b"")
            cleanup.assert_called_once()

    def test_forbid_unexpected_diagnostics(self):
        from contextlib import redirect_stdout
        from io import StringIO
        from types import SimpleNamespace
        captured = StringIO()
        names = " ".join(sorted(self.runner.CASES)) + "\n"
        result = SimpleNamespace(returncode=0, stdout=names.encode(), stderr=b"PRIVATE_MARKER")
        with patch.object(sys, "argv", ["run.py"]), patch.object(self.runner.delivery, "build"), \
                patch.object(self.runner.delivery, "preflight"), patch.object(
                    self.runner, "execute", return_value=result):
            with redirect_stdout(captured), self.assertRaises(RuntimeError):
                self.runner.main()
        self.assertNotIn("PRIVATE_MARKER", captured.getvalue())

    def test_created_only_cleanup(self):
        from subprocess import TimeoutExpired
        cid = "c"*64
        with patch.object(self.runner.sp, "run", side_effect=TimeoutExpired("child", 20)), \
                patch.object(self.runner.sp, "check_output", side_effect=[cid.encode(), b""]) as command, \
                patch.object(self.runner, "removed", side_effect=[RuntimeError(), None]):
            with self.assertRaises(TimeoutExpired):
                self.runner.execute("image", b"")
        check, remove = (item.args[0] for item in command.call_args_list)
        self.assertIn("status=created", check)
        self.assertIn("ancestor=image", check)
        self.assertTrue(any(arg.startswith("label=ohh.009=") for arg in check))
        self.assertEqual(remove, ["docker", "rm", cid])

    def test_timeout_assertions_isolate_one_call(self):
        import ast
        tree = ast.parse((HERE / "test_participant.py").read_text())
        checks = []
        for block in (node for node in ast.walk(tree) if isinstance(node, ast.With)):
            context = block.items[0].context_expr
            if ast.unparse(context) == "self.assertRaises(TimeoutError)":
                calls = [node for node in ast.walk(block.body[0]) if isinstance(node, ast.Call)]
                self.assertEqual(len(block.body), 1)
                self.assertEqual(len(calls), 1, f"ambiguous timeout at line {block.lineno}")
                checks.append(ast.unparse(calls[0].func))
        self.assertIn("self.transport.receive", checks)

    def test_source_hygiene(self):
        import ast
        for filename in self.runner.SOURCES | {"run.py"}:
            tree = ast.parse((HERE / filename).read_text())
            for previous, current in zip(tree.body, tree.body[1:]):
                if isinstance(current, (ast.ClassDef, ast.FunctionDef)):
                    first = min([current.lineno, *(d.lineno for d in current.decorator_list)])
                    self.assertGreaterEqual(first - previous.end_lineno, 3, current.name)
            names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
            for node in ast.walk(tree):
                if isinstance(node, (ast.Import, ast.ImportFrom)):
                    for mod in node.names:
                        self.assertIn(mod.asname or mod.name.split(".")[0], names, filename)
            repeats = [n for n in ast.walk(tree) if isinstance(n, ast.Constant)
                       and n.value == b"unknown. Review again."]
            self.assertLessEqual(len(repeats), 1)


if __name__ == "__main__":
    unittest.main()
