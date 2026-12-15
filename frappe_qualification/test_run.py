"""Negative checks for the isolated installer and the installed app contract."""
from pathlib import Path
import importlib.util
import sys
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))


def publish(pilot):
    return pilot.api("approver", "/management/v1/control", {"operation": "publish"})


class Entry(unittest.TestCase):
    def launcher(self):
        self.assertIsNotNone(importlib.util.find_spec("run"), "no independent paired launcher")
        import run
        return run

    def test_require_every_success(self):
        run = self.launcher()
        self.assertTrue(hasattr(run, "complete"), "no named result check")
        self.assertTrue(run.complete(list(run.CASES)))
        for names in (list(run.CASES)[1:], list(run.CASES) + ["extra"], list(run.CASES) * 2):
            self.assertFalse(run.complete(names))

    def test_partial_message_expires(self):
        import os
        import threading
        from types import SimpleNamespace
        run = self.launcher()
        r, w = os.pipe()
        with os.fdopen(r, "rb", buffering=0) as source, os.fdopen(w, "wb", buffering=0) as sink:
            sink.write(b'1')
            done = threading.Timer(.2, sink.write, args=[b'\n'])
            done.start()
            try:
                proc = SimpleNamespace(stdout=source)
                with self.assertRaisesRegex(RuntimeError, "runtime deadline"):
                    run.receive(proc, .04)
            finally:
                done.join()

    def test_large_frame(self):
        import os
        import threading
        import json
        from types import SimpleNamespace
        run = self.launcher()
        r, w = os.pipe()
        os.set_blocking(w, False)
        frame = {"value": "x"*200000}
        out = []
        with os.fdopen(r, "rb") as source:
            thread = threading.Thread(target=lambda: out.append(source.readline()))
            thread.start()
            with os.fdopen(w, "wb", buffering=0) as sink:
                run.send(SimpleNamespace(stdin=sink), frame)
            thread.join(timeout=2)
        self.assertEqual(len(out[0]), len(json.dumps(frame))+1)

    def test_normal_removal_waits_for_daemon(self):
        from unittest.mock import Mock
        run = self.launcher()
        proc = Mock()
        proc.wait.return_value = 0
        with patch.object(run, "listed", side_effect=[True, False]), patch("time.sleep"), \
                patch.object(run, "output", return_value="b"*64) as command:
            run.cleanup([("web", proc)])
            command.assert_not_called()

    def test_both_removals_checked(self):
        run = self.launcher()
        self.assertTrue(hasattr(run, "cleanup"), "missing paired cleanup")
        with patch.object(run, "removed", side_effect=[RuntimeError(), None]) as checked:
            with self.assertRaises(RuntimeError):
                run.cleanup([("web", None), ("hub", None)])
        self.assertEqual(checked.call_count, 2)

    def test_stuck_client_does_not_skip_other_runtime(self):
        from unittest.mock import Mock, call
        run = self.launcher()
        client = Mock()
        client.wait.side_effect = [run.sp.TimeoutExpired("docker", 12), 0]
        with patch.object(run, "removed") as checked:
            with self.assertRaises(RuntimeError):
                run.cleanup([("web", client), ("hub", None)])
        client.kill.assert_called_once_with()
        self.assertEqual(client.wait.call_args_list, [call(timeout=12), call(timeout=5)])
        self.assertEqual(checked.call_args_list, [call("web"), call("hub")])

    def test_forced_removal_requires_verified_owner(self):
        from unittest.mock import Mock, call
        run = self.launcher()
        for identity in ("", "a"*64, "b"*64 + "\n" + "c"*64):
            with self.subTest(identity=identity), \
                    patch.object(run, "removed", side_effect=[RuntimeError(), None]) as checked, \
                    patch.object(run, "listed", return_value=True), \
                    patch.object(run, "output", return_value=identity) as command:
                pairs = [("web", Mock())]
                if identity == "a"*64:
                    with self.assertRaisesRegex(RuntimeError, "incomplete paired cleanup"):
                        run.cleanup(pairs)
                else:
                    run.cleanup(pairs)
                expected = [call("docker", "ps", "-aq", "--no-trunc", "--filter",
                                 "name=^/web$", "--filter", "label=ohh.007=web")]
                if identity == "a"*64:
                    expected.append(call("docker", "rm", "-f", identity))
                self.assertEqual(command.call_args_list, expected)
                self.assertEqual(checked.call_args_list, [call("web"), call("web")])

    def test_credential_separation(self):
        run = self.launcher()
        self.assertTrue(hasattr(run, "passwords"), "all actors share one password")
        users = ["a", "b", "c", "d", "e"]
        values = run.passwords(users)
        self.assertEqual(set(values), set(users) | {"Administrator"})
        self.assertNotIn("Administrator", users)
        self.assertEqual(len(set(values.values())), 6)
        self.assertFalse(set(values.values()) & set(run.passwords(users).values()))

    def test_disclosure_probe(self):
        self.assertTrue((HERE / "inspection.py").exists(), "no cache and database inspection")
        from inspection import clean
        for value in (b"rejected-argument", b"unexpected-channel", b"raw-management"):
            with self.assertRaises(ValueError):
                clean([b"safe", b"prefix " + value], [value])
        clean([b"aggregate"], [b"forbidden"])

    def test_worker_reuse(self):
        from inspection import workers
        first, other = ("worker-1", 0), ("worker-2", 1)
        switched = (first[0], 1)
        for observed in ([], [first], [first, other, first, other], [first, switched]):
            with self.assertRaises(ValueError):
                workers(observed)
        workers([first, switched, other])

    def test_approval_needs_both_dispatches(self):
        from types import SimpleNamespace
        from unittest.mock import Mock
        import inspection
        self.assertTrue(hasattr(inspection, "paired"), "missing independent concurrent dispatch check")
        pilot = SimpleNamespace(api=Mock(return_value=(200, {})))

        def single_dispatch():
            with inspection.paired([pilot], [200, 404], timeout=.05):
                publish(pilot)

        with self.assertRaisesRegex(AssertionError, "missing or unexpected service outcomes"):
            with inspection.paired([pilot], [200, 404]):
                pass
        with self.assertRaisesRegex(AssertionError, "missing concurrent dispatch"):
            single_dispatch()
        pilot.api.assert_not_called()

    def test_race_rejects_wrong_operation(self):
        from types import SimpleNamespace
        from unittest.mock import Mock
        from inspection import paired
        pilot = SimpleNamespace(api=Mock())

        def wrong_operation():
            with paired([pilot], [200, 404], operation="publish"):
                pilot.api("approver", "/management/v1/control", {"operation": "review"})

        with self.assertRaisesRegex(AssertionError, "unexpected management request"):
            wrong_operation()
        pilot.api.assert_not_called()

    def test_matching_race_outcomes(self):
        from concurrent.futures import ThreadPoolExecutor
        from types import SimpleNamespace
        from unittest.mock import Mock
        import inspection
        self.assertTrue(hasattr(inspection, "paired"), "missing independent Rust outcomes")
        pilot = SimpleNamespace(api=Mock(side_effect=[(200, {}), (404, None)]))

        def race():
            with ThreadPoolExecutor(max_workers=2) as pool, inspection.paired([pilot], [200, 404]):
                list(pool.map(lambda _: publish(pilot), range(2)))

        race()
        pilot.api.side_effect = [(200, {}), (503, None)]
        with self.assertRaisesRegex(AssertionError, "missing or unexpected service outcomes"):
            race()

    def test_pinned(self):
        run = self.launcher()
        self.assertEqual(run.IMAGE, "sha256:70f4af2fbc88f86ea40b1e984c5685a709fe62e06b793f1f688846ae226ef711")
        with self.assertRaises(ValueError):
            run.upload([HERE.parent / "AGENTS.md"])

    def test_no_mounts_or_external_network(self):
        run = self.launcher()
        for args in (run.WEB, run.HUB):
            for flag in ("--rm", "--read-only", "--cap-drop=ALL", "--init=false",
                         "--security-opt=no-new-privileges", "--log-driver=none"):
                self.assertIn(flag, args)
            self.assertFalse(set(args) & {"-v", "--mount", "-p", "--publish", "--privileged"})
        self.assertIn("--network=none", run.HUB)
        self.assertEqual(run.WEB.count("--tmpfs"), 3)

    def test_refuse_lingering_container(self):
        run = self.launcher()
        with patch.object(run, "listed", return_value=True), patch("time.sleep"):
            with self.assertRaises(RuntimeError):
                run.removed("ohh-007-" + "a"*32)

    def test_preflight(self):
        run = self.launcher()
        msg = b"Watchdog armed with disposable canaries"
        for status, marker, elapsed in ((0, msg, 6), (137, b"", 6), (137, msg, 1)):
            with self.assertRaises(RuntimeError):
                run.expiry(status, marker, elapsed)

    def test_envelope(self):
        path = HERE.parent / "exchange_admin/exchange_admin"
        sys.path.insert(0, str(path.parent))
        self.assertIsNotNone(importlib.util.find_spec("exchange_admin.session"),
                             "no pre-normalization boundary for installed requests")
        from exchange_admin.session import arguments
        self.assertEqual(arguments(b'{"operation":"review"}'), {"operation":"review"})
        for body in (b'{"operation":"review","operation":"review"}', b'[]', b'{"cmd":null}',
                     b'{"operation":"review","principal":"other"}',
                     b'{"operation":"draft","revision":true}', b'{"operation":"pause","role":"editor"}',
                     b'{"operation":"pause","digest":null}', b'{"operation":"grant"}',
                     b'{"operation":"retry","revision":1,"delivery_id":"not-id"}'):
            with self.assertRaises(ValueError):
                arguments(body)

    def test_installed_entry_point(self):
        self.assertTrue((HERE.parent / "exchange_admin/exchange_admin/session.py").is_file(),
                        "installed request binding absent")


if __name__ == "__main__":
    unittest.main()
