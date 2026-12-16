"""Regression checks for the first hosted report on the offline operator."""
import ast
import inspect
from pathlib import Path
import unittest

import build_release
import qualify_release
import sandbox
import service
import target

HERE = Path(__file__).resolve().parent


def nodes(root, kind):
    return [item for item in ast.walk(root) if isinstance(item, kind)]


def module(name):
    return ast.parse((HERE/name).read_text())


class Review(unittest.TestCase):
    def test_exception_scope(self):
        for name in ("lifecycle", "release", "shutdown", "proof"):
            for case in nodes(module("test_"+name+".py"), ast.With):
                contexts = (part.context_expr for part in case.items)
                if any(isinstance(c, ast.Call) and getattr(c.func, "attr", "").startswith("assertRaises")
                       for c in contexts):
                    calls = sum(len(nodes(line, ast.Call)) for line in case.body)
                    with self.subTest(group=name, line=case.lineno):
                        self.assertEqual(calls, 1)

    def test_precise_assertions(self):
        for path in ("test_proof.py", "../ci/test_distribution.py"):
            for call in nodes(module(path), ast.Call):
                if getattr(call.func, "attr", "") == "assertTrue":
                    with self.subTest(source=path, line=call.lineno):
                        self.assertNotIsInstance(call.args[0], ast.Compare)

    def test_relation_decimal_fields(self):
        body = inspect.getsource(service)
        for line in body.splitlines():
            if "base/" in line:
                with self.subTest(pattern=line.strip()):
                    self.assertNotIn("[0-9]", line)

    def test_rust_and_supervisor_socket_match(self):
        command = sandbox.profile("target")
        work = Path(next(arg[10:] for arg in command if arg.startswith("--workdir=")))
        rust = HERE.parent/"durable-delivery/src/bin/recovery/journal.rs"
        address = rust.read_text().split('"host=', 1)[1].split(" ", 1)[0]
        self.assertEqual(service.socket_endpoint(work), Path(address))

    def test_unambiguous_target_identity(self):
        assignments = nodes(module("target.py"), ast.Attribute)
        self.assertFalse(any(isinstance(a.ctx, ast.Store) and a.attr == "target" for a in assignments))

    def test_private_installation_mount(self):
        expected = "/run/openhealthhub"
        command = sandbox.profile("target")
        mounts = [command[i+1] for i, key in enumerate(command) if key == "--tmpfs"]
        self.assertEqual(len(mounts), 2)
        with self.subTest(role="launcher"):
            self.assertEqual({path.split(":")[0] for path in mounts if ",exec," in path}, {expected})
        with self.subTest(role="service"):
            self.assertEqual(service.ROOT, Path(expected))
        with self.subTest(role="observer"):
            self.assertEqual(target.ROOT, expected)
        with self.subTest(role="scratch"):
            for mount in mounts:
                self.assertIn("mode=0700", mount)
                self.assertIn("uid=65534", mount)
                self.assertIn("gid=65534", mount)

    def test_no_publication_path_input(self):
        self.assertEqual(len(inspect.signature(build_release.publish).parameters), 0)

    def test_installer_script_stays_out_of_arguments(self):
        routine = inspect.getsource(qualify_release.install_app)
        self.assertIn("launcher.BOOT", routine)
        self.assertNotIn("read_text()", routine)

    def test_observer_name(self):
        values = nodes(module("../installed/run.py"), ast.Constant)
        self.assertEqual(sum(v.value == "observer.py" for v in values), 1)
