"""008 launcher evidence and browser boundary regressions."""
import importlib
import importlib.util
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(1, str(HERE.parent / "exchange_admin"))


def load(case, name):
    case.assertIsNotNone(importlib.util.find_spec(name), "missing " + name)
    return importlib.import_module(name)


class Launcher(unittest.TestCase):
    def setUp(self):
        self.launch = load(self, "screen_run")

    def test_reject_driver_or_profile_drift(self):
        for key in ("driver", "policy"):
            with self.assertRaises(ValueError):
                self.launch.verified(key, b"replacement")

    def test_sandbox_requires_live_nested_filters(self):
        browser = dict(uid=1000, caps=0, nnp=1, mode=2, depth=1, filters=2)
        child = dict(browser, depth=3, filters=3)
        ok = self.launch.sandboxed
        self.assertTrue(ok(browser, [child]))
        self.assertFalse(ok(browser, []))
        for k, v in dict(uid=0, caps=1, nnp=0, mode=0, depth=1, filters=2).items():
            self.assertFalse(ok(browser, [child, dict(child, **{k: v})]), k)
        self.assertFalse(ok(dict(browser, uid=0), [child]))

    def test_observer_supports_fresh_real_logins(self):
        import ast
        src = ast.parse((HERE / "controller.py").read_text())
        funcs = {n.name: n for n in ast.walk(src) if isinstance(n, ast.FunctionDef)}
        self.assertIn("login", [n.arg for n in funcs["reset"].args.args])
        self.assertIn("cases", [n.arg for n in funcs["main"].args.args])

    def test_repeat_inspection_after_retry(self):
        import sqlite3
        import inspection
        from types import SimpleNamespace

        cache = {}
        fake = SimpleNamespace(Redis=lambda **kw: SimpleNamespace(
            set=cache.__setitem__, delete=cache.pop))
        with sqlite3.connect(":memory:") as db:
            def sql(query, params=()):
                if query.startswith("SELECT") and "inspection_control" not in query:
                    return []
                if query.startswith(("CREATE", "DROP")) and db.in_transaction:
                    raise RuntimeError("implicit commit during inspection")
                return db.execute(query.replace("%s", "?"), params)
            with patch.dict(sys.modules, redis=fake), patch.object(inspection, "cached",
                    return_value=cache.values()), patch.object(Path, "rglob", return_value=[]):
                for _ in range(2):
                    db.commit()
                    inspection.inspect(SimpleNamespace(sql=sql), "synthetic", [b"forbidden"])

    def test_named_installed_checks(self):
        import ast
        src = ast.parse((HERE / "screen_cases.py").read_text())
        names = {n.name for n in ast.walk(src) if isinstance(n, ast.FunctionDef) and n.name.startswith("test_")}
        self.assertEqual(names, self.launch.CASES)
        self.assertEqual(len(names), 11)

    def test_observe_retired_process_without_hiding_live_failure(self):
        import subprocess
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            proc = Path(tmp) / "17"
            proc.mkdir()
            (proc / "comm").write_text("chrome")
            (proc / "cmdline").write_bytes(b"")
            source = self.launch.PROCESSES.replace("'/proc'", repr(tmp))
            for state, code in [("Z (zombie)", 0), ("R (running)", 1)]:
                (proc / "status").write_text("State:\t" + state + "\n")
                result = subprocess.run([sys.executable, "-IB", "-c", source], capture_output=True)
                self.assertEqual(result.returncode, code, result.stderr)

    def test_stalled_writer_partial_and_coalesced_greeting(self):
        import os
        import time
        from types import SimpleNamespace
        r, w = os.pipe()
        with os.fdopen(r, "rb", buffering=0) as source, os.fdopen(w, "wb", buffering=0) as sink:
            client = SimpleNamespace(stdin=sink, stdout=source)
            self.assertTrue(hasattr(self.launch, "handshake"), "missing bounded handshake")
            sink.write(b'Loopback verified, no external routes, independent watchdog active.\n'
                       b'Fresh trust rejects prior signature. Teardown, 24h and day-30 boundaries verified.\n'
                       b'"sandbox"\n')
            self.launch.handshake(client, 1)
            sink.write(b'Loopback')
            start = time.monotonic()
            with self.assertRaises(RuntimeError):
                self.launch.handshake(client, .05)
            oversized = bytes(3_100_000)
            with self.assertRaises(RuntimeError):
                self.launch.write_input(client, oversized, .05)
            self.assertLess(time.monotonic() - start, 2)

    def test_fixed_browser_sources_only(self):
        import tempfile
        self.assertTrue(hasattr(self.launch, "browser_files"))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ("screen_cases.py", "browser.js"):
                (root / name).write_bytes(b"regular")
            with patch.object(self.launch, "HERE", root):
                self.assertEqual(self.launch.browser_files(), (b"regular", b"regular"))
                for name in ("screen_cases.py", "browser.js"):
                    file = root / name
                    file.rename(root / "external")
                    file.symlink_to(root / "external")
                    with self.assertRaises(ValueError):
                        self.launch.browser_files()
                    file.unlink()
                    (root / "external").rename(file)

    def test_oversized_source_rejected_without_whole_read(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(self.launch, "CACHE", Path(tmp)), patch.object(
                    Path, "read_bytes", side_effect=AssertionError("unbounded read")):
                for key, limit in (("driver", 3070084), ("policy", 12997)):
                    with (Path(tmp) / key).open("wb") as handle:
                        handle.truncate(limit + 1)
                    with self.assertRaises(ValueError):
                        self.launch.source(key, key)

    def test_interactions_have_isolated_runner(self):
        self.assertTrue(hasattr(self.launch, "interactions"))
        from subprocess import CalledProcessError
        with patch.object(self.launch.sp, "run", side_effect=CalledProcessError(1, "fixture")) as execute:
            profile = Path("profile")
            with self.assertRaises(CalledProcessError):
                self.launch.interactions(b"driver", profile)
            args = execute.call_args
            self.assertIn("--network=none", args.args[0])
            self.assertTrue(args.kwargs["check"])
            for name in (b"test_interaction.js", b"screen.css", b"screen.js", b"screen.html"):
                self.assertIn(name, args.kwargs["input"])

    def test_relay_budget(self):
        from test_quality import Quality
        Quality().check_budget(HERE / "screen_run.py", "relay")

    def test_private_browser_settings(self):
        args = self.launch.browser_args("abc", Path("/tmp/policy"))
        for flag in ("--cap-drop=ALL", "--security-opt=no-new-privileges",
                     "--read-only", "--user=1000:1000", "--network=container:abc"):
            self.assertIn(flag, args)
        for flag in ("--privileged", "--ipc=host", "--network=host", "--no-sandbox"):
            self.assertNotIn(flag, args)

    def test_missing_repeated_or_failed_case_cannot_pass(self):
        cases = sorted(self.launch.CASES)
        self.assertGreaterEqual(len(cases), 7)
        def complete(names, errors):
            return self.launch.complete(dict(count=len(names), passed=names, failed=errors))
        self.assertTrue(complete(cases, []))
        for names in (cases[:-1], cases + ["extra"], cases[:-1] + cases[:1]):
            self.assertFalse(complete(names, []))
        self.assertFalse(complete(cases, ["denied"]))

    def test_interrupted_launch_checks_all_three_removals(self):
        def interrupt():
            with self.launch.runtimes("isolated") as active:
                active["isolated"] = "started"
                raise TimeoutError

        with patch.object(self.launch.run, "cleanup") as cleanup:
            with self.assertRaises(TimeoutError):
                interrupt()
        cleanup.assert_called_once_with([("isolated-browser", None),
                                         ("isolated-web", None), ("isolated", "started")])

class Boundary(unittest.TestCase):
    def setUp(self):
        self.screen = load(self, "exchange_admin.screen")
        self.valid = dict(PATH_INFO="/screen/submit", REQUEST_METHOD="POST",
                          HTTP_HOST="127.0.0.1:8080", HTTP_ORIGIN="http://127.0.0.1:8080",
                          HTTP_SEC_FETCH_SITE="same-origin", HTTP_SEC_FETCH_MODE="same-origin",
                          HTTP_SEC_FETCH_DEST="empty", HTTP_COOKIE="sid=abc",
                          HTTP_X_FRAPPE_CSRF_TOKEN="opaque", CONTENT_TYPE="application/json",
                          CONTENT_LENGTH="22", QUERY_STRING="", REMOTE_ADDR="127.0.0.1",
                          **{"wsgi.url_scheme": "http"})

    def test_scope_and_header_contract(self):
        boundary = self.screen.adapt
        good = boundary(self.valid)
        self.assertEqual(good["PATH_INFO"], "/api/method/exchange_admin.api.submit")
        self.assertEqual(good["HTTP_COOKIE"], "sid=abc")
        self.assertNotIn("HTTP_ORIGIN", good)
        for k, v in dict(HTTP_ORIGIN="https://other.invalid", HTTP_SEC_FETCH_SITE="none",
                         HTTP_HOST="localhost", HTTP_COOKIE="sid=a; sid=b",
                         HTTP_X_ROLE="operator", HTTP_AUTHORIZATION="token",
                         HTTP_X_FRAPPE_CSRF_TOKEN="", HTTP_SEC_FETCH_MODE="navigate",
                         HTTP_X_FORWARDED_HOST="other", HTTP_SEC_FETCH_DEST="iframe",
                         PATH_INFO="/screen/other", CONTENT_TYPE="text/plain",
                         REQUEST_METHOD="GET", QUERY_STRING="role=operator").items():
            candidate = dict(self.valid, **{k: v})
            with self.subTest(k=k), self.assertRaises(ValueError):
                boundary(candidate)

    def test_no_missing_origin_or_metadata(self):
        for k in ("HTTP_ORIGIN", "HTTP_SEC_FETCH_MODE", "HTTP_SEC_FETCH_DEST", "HTTP_SEC_FETCH_SITE"):
            candidate = self.valid.copy()
            del candidate[k]
            with self.subTest(k=k), self.assertRaises(ValueError):
                self.screen.adapt(candidate)

    def test_second_profile_preserves_session_fields(self):
        from exchange_admin.session import arguments
        for payload in (b'{"operation":"review","tenant":"x"}',
                        b'{"operation":"review","operation":"pause"}',
                        b'{"operation":"draft","revision":true}'):
            with self.assertRaises(ValueError):
                arguments(payload)

    def test_only_mapped_session_can_present_role(self):
        row = {"user": "alice", "role": "editor"}
        authorized = self.screen.mapped_role
        self.assertEqual(authorized("alice", {"alice":row}, {"alice":dict(row)}), "editor")
        for current in ({}, {"alice":dict(row, user="bob")}, {"alice":dict(row, role="approver")}):
            self.assertIsNone(authorized("alice", {"alice":row}, current))
        for role in ("source", "destination", "worker"):
            denied = {"alice":dict(row, role=role)}
            self.assertIsNone(authorized("alice", denied, denied))


if __name__ == "__main__":
    unittest.main()
