"""Review regressions for the isolated 008 screen and its browser driver.

Static contracts complement the installed checks. The installed suite owns
session enforcement, focus, actual rendering, service and receiver outcomes.
"""
import ast
from pathlib import Path
import re
import sys
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(1, str(HERE.parent / "exchange_admin"))
import screen_run
import test_quality
from exchange_admin import screen

APP = test_quality.APP
UI = (APP / "screen.js").read_text()
HTML = (APP / "screen.html").read_text()
DRIVER = (HERE / "browser.js").read_text()
INTERACTIONS = (HERE / "test_interaction.js").read_text()
SCRIPTS = {"driver": DRIVER, "interactions": INTERACTIONS}


def matching_lines(text, pattern):
    return [line.strip() for line in text.splitlines() if re.search(pattern, line)]


class Page(unittest.TestCase):
    def test_live_result(self):
        self.assertRegex(HTML, r'<output [^>]*id="status"[^>]*aria-live="polite"')
        self.assertRegex(UI, r'text\("status", message\)')

    def test_named_approval_even_before_script_runs(self):
        self.assertRegex(HTML, r'<h2 id="approvalTitle">[^<\s][^<]+</h2>')

    def test_audit_membership(self):
        for name, field in (("actors", "role"), ("actions", "operation")):
            with self.subTest(field=field):
                self.assertIn(f"{name}.has(row.{field})", UI)

    def test_pending_operations_have_one_type(self):
        writes = matching_lines(UI, r'\bpending\s*=(?!=)')
        self.assertTrue(writes)
        self.assertFalse(any(re.search(r'\b(true|false)\b', line) for line in writes),
                         "pause during review or retry requires an operation name")

    def test_rejections_identify_the_invalid_projection_without_data(self):
        errors = matching_lines(UI, r'throw new TypeError\(')
        self.assertTrue(errors)
        for line in errors:
            with self.subTest(guard=line):
                self.assertRegex(line, r'TypeError\("[a-zA-Z .-]+"\)')

    def test_explicit_dispatch_lifecycle(self):
        for arg in ("body", "confirmation"):
            with self.subTest(action=arg):
                self.assertRegex(UI, r'(?:await|void) submit\(' + arg + r'\)')

    def test_submit_branch_budget(self):
        # Guard the dispatcher as pause, retry and session handling evolve.
        start = UI.index("async function submit(")
        body = UI[start:UI.index("\n    }", start)]
        branches = re.findall(r"\b(?:if|for|while)\s*\(|\bcatch\b|\s\?\s", body)
        self.assertLessEqual(len(branches), 8, "separate response handling and completion")

    def test_csrf_header_is_a_name(self):
        self.assertEqual(getattr(screen, "CSRF_HEADER", None), "X-Frappe-CSRF-Token")

    def test_only_loopback_can_claim_a_local_origin(self):
        env = dict(PATH_INFO=screen.SUBMIT, HTTP_HOST=screen.HOST, HTTP_ORIGIN="http://127.0.0.1:8080",
                   HTTP_SEC_FETCH_SITE="same-origin", HTTP_SEC_FETCH_MODE="same-origin",
                   HTTP_SEC_FETCH_DEST="empty", HTTP_COOKIE="sid=abc", HTTP_X_FRAPPE_CSRF_TOKEN="test",
                   REQUEST_METHOD="POST", CONTENT_TYPE="application/json",
                   REMOTE_ADDR="127.0.0.1", **{"wsgi.url_scheme": "http"})
        self.assertIn("PATH_INFO", screen.adapt(env))
        for field, bad in (("REMOTE_ADDR", "192.0.2.4"), ("wsgi.url_scheme", "https"),
                           ("HTTP_ORIGIN", env["HTTP_ORIGIN"] + "/")):
            wrong = dict(env)
            wrong[field] = bad
            with self.subTest(field=field), self.assertRaises(ValueError):
                screen.adapt(wrong)

    def test_session_cookie_flags_including_retirement(self):
        tree = ast.parse((APP / "screen.py").read_text())
        for action in ("set_cookie", "delete_cookie"):
            with self.subTest(action=action):
                call, = [node for node in ast.walk(tree) if isinstance(node, ast.Call)
                         and isinstance(node.func, ast.Attribute) and node.func.attr == action]
                flags = {kw.arg: kw.value for kw in call.keywords}
                for name in ("secure", "httponly"):
                    self.assertIs(ast.literal_eval(flags[name]) if name in flags else None, True)


class Browser(unittest.TestCase):
    def test_driver_imports_from_own_directory(self):
        for label, script in SCRIPTS.items():
            with self.subTest(label=label):
                self.assertRegex(script, r'from "\./package/index\.mjs"')

    def test_no_shared_directory_for_drivers_or_assets(self):
        for label, script in SCRIPTS.items():
            for line in matching_lines(script, r'chromium.*(?:require|from)|fulfill\(\{path:'):
                with self.subTest(label=label, source=line):
                    self.assertNotIn('"/', line)

    def test_private_working_directory_before_unpacking(self):
        for name in ("BOOT", "INTERACTION_BOOT"):
            with self.subTest(name=name):
                script = getattr(screen_run, name, "")
                self.assertIn("mkdtemp(", script)
                self.assertLess(script.index("chdir("), script.index("extractall("))

    def test_async_entry_points_propagate_failure(self):
        for label, script in SCRIPTS.items():
            with self.subTest(label=label):
                self.assertIn("await main()", script)

    def test_redirect_fixture_is_https_and_intercepted(self):
        for pattern in ("Location", "page.route"):
            with self.subTest(use=pattern):
                line, = [line for line in INTERACTIONS.splitlines()
                         if "unexpected.invalid" in line and pattern in line]
                self.assertIn("https://unexpected.invalid/", line)

    def test_browser_never_skips_keyboard_navigation(self):
        self.assertNotIn(".fill(", DRIVER)
        self.assertIn("keyboard.insertText(", DRIVER)

    def test_audit_fixtures_construct_arrays_explicitly(self):
        for line in matching_lines(INTERACTIONS, r"\bArray\("):
            with self.subTest(source=line):
                self.assertNotRegex(line, r"(?<!new )\bArray\(")

    def test_exact_route_membership(self):
        self.assertIn("allowed.has(route.request().url())", DRIVER)

    def test_numeric_patterns(self):
        for line in matching_lines(DRIVER, r'assert.match\(revision|screen status \('):
            with self.subTest(use=line):
                self.assertIn(r"\d", line)
                self.assertNotIn("[0-9]", line)

    def test_diagnostic_groups(self):
        self.assertRegex(DRIVER, r'const where = .+\.exec\(String\(error.stack\)\)')

    def test_negative_controls_use_an_independent_page_function(self):
        self.assertRegex(DRIVER, r'(?m)^async function attempt\(')
        self.assertIn("page.evaluate(attempt,", DRIVER)


class Harness(unittest.TestCase):
    def test_handshake_branch_budget(self):
        test_quality.Quality().check_budget(HERE / "screen_run.py", "handshake")

    def test_repeated_cache_inspection_uses_mock_configuration(self):
        tree = ast.parse((HERE / "test_screen.py").read_text())
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and ast.unparse(node.func) == "patch.object":
                self.assertFalse(any(isinstance(arg, ast.Lambda) for arg in node.args))

    def test_only_the_refusal_can_raise(self):
        tree = ast.parse((HERE / "test_screen.py").read_text())
        for node in ast.walk(tree):
            if not isinstance(node, ast.With):
                continue
            if any("assertRaises" in ast.unparse(item.context_expr) for item in node.items):
                calls = [call for stmt in node.body for call in ast.walk(stmt) if isinstance(call, ast.Call)]
                with self.subTest(line=node.lineno):
                    self.assertEqual(len(calls), 1)


if __name__ == "__main__":
    unittest.main()
