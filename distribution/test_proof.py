"""Independent operator evidence and strict frame boundaries."""
from base64 import b64decode
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import accept
import build_release
import configuration
import drill
import seal
import target
from test_configuration import binding
from test_release import SOURCE


def synthetic():
    obj = target.Target.__new__(target.Target)
    obj.identity = secrets.token_hex(32)
    obj.trust = {"digest": "10"*32}
    obj.metadata = {"sha256": {seal.BINARY: "11"*32}}
    obj.provision(binding())
    return obj


class Evidence(unittest.TestCase):
    def test_exact_disclosure(self):
        obj = synthetic()
        reports = set()
        for release in (obj.trust["digest"], "20"*32):
            for tenant in (obj.plan["binding"], binding()):
                raw = seal.encode(obj.plan | {"binding": tenant})
                plan = seal.digest_of(raw)
                keys = seal.encode(obj.keys | {"release": release, "plan": plan})
                selected = configuration.resolve(raw, keys, obj.identity, release)
                expected = {"state": "planned", "version": seal.VERSION, "purpose": "billing",
                            "schema": 1, "release": release, "plan": plan}
                self.assertEqual(selected.report(), expected)
                reports.add(seal.encode(selected.report()))
        self.assertEqual(len(reports), 4)

    def test_one_role_reused_under_new_reference(self):
        left, right = synthetic(), synthetic()
        right.keys["keys"][right.plan["roles"]["pause"]] = left.keys["keys"][left.plan["roles"]["master"]]
        records = []
        for index, obj in enumerate((left, right)):
            with patch.object(obj, "view", return_value={"ledger": index, "witness": index}):
                records.append(obj.identities() | {"removed": True})
        verifier = accept.Fresh()
        with self.assertRaisesRegex(AssertionError, "shared"):
            verifier.verify_records(records)

    def test_stable_ledger_evidence(self):
        obj = synthetic()
        obj.id = "synthetic"
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)/"exchange"
            control = root/"data/global/pg_control"
            control.parent.mkdir(parents=True)
            (root/"journal").mkdir()
            (root/"journal/witness").write_bytes(secrets.token_bytes(32))

            def capture(*args):
                script = args[-1].replace("Path('/run/openhealthhub')", "Path.cwd()")
                return subprocess.check_output([sys.executable, "-IB", "-c", script], cwd=folder)

            def observe(head):
                control.write_bytes(head + secrets.token_bytes(8184))
                with patch.object(target, "output", capture):
                    return obj.identities()["ledger"]

            head = secrets.token_bytes(8)
            one = observe(head)
            self.assertEqual(one, observe(head))
            self.assertNotEqual(one, observe(secrets.token_bytes(8)))

    def run_command(self, data, *, refuse=True):
        obj = synthetic()
        result = SimpleNamespace(stdout=data, stderr=b"", returncode=int(refuse))
        with patch.object(obj, "argv", return_value=[]), patch.object(obj, "packet", return_value=b""), \
                patch.object(target.sp, "run", return_value=result):
            return obj.command("remove", refuse=refuse)

    def test_single_refusal(self):
        response = b'{"error":"ownership"}\n'
        self.assertEqual(self.run_command(response), {"error": "ownership"})
        for extra in (b"unrelated\n", b'{"result":"ready"}\n', b" ", b"\n"):
            with self.subTest(extra=extra), self.assertRaises(AssertionError):
                self.run_command(extra+response)

    def test_closed_response(self):
        for malformed in (b'{"error":"ownership","more":true}\n', b'{"error": "ownership"}\n',
                          b'{"result":"ready"}\n', b'{"error":"raw diagnostic"}\n', b'{"error":"storage"}'):
            with self.subTest(frame=malformed), self.assertRaises(AssertionError):
                self.run_command(malformed)
        with self.assertRaises(AssertionError):
            self.run_command(b'{"state":"empty","field":"unexpected"}\n', refuse=False)

    def test_verified_removal_drops_authority(self):
        obj = synthetic()
        data = seal.encode({"version": seal.VERSION, "schema": 1, "state": "empty"})+b"\n"
        result = SimpleNamespace(stdout=data, stderr=b"", returncode=0)
        with patch.object(obj, "argv", return_value=[]), patch.object(obj, "packet", return_value=b""), \
                patch.object(target.sp, "run", return_value=result):
            obj.command("remove")
        self.assertFalse(obj.plan or obj.keys)

    def test_no_carryover_between_reservations(self):
        obj = synthetic()
        self.assertTrue(hasattr(obj, "fingerprints"))
        previous = obj.fingerprints()
        self.assertEqual(len(previous), 10)
        obj.discard()
        obj.provision(binding())
        self.assertTrue(previous.isdisjoint(obj.fingerprints()))

    def test_channel_uses_authenticated_module(self):
        files = self.adapters()
        with patch("adapters.channel.envelope", side_effect=AssertionError("stale module")):
            frame = drill.verify_adapters(files)
            self.assertTrue(callable(frame))
            row = {"generation": 1, "revision": 0, "challenge": "value"}
            reply = frame(row, {"op": "status"}, "auditor", lambda *_: "")
            self.assertEqual(reply["signature"], "")

    def test_peer_gets_authenticated_bytes(self):
        files = self.adapters()
        observer = files["adapters/observer.py"]
        original = drill.sites.upload

        def changed(*names, **kwargs):
            rows = original(*names, **kwargs)
            rows["observer.py"] = "Y2hhbmdlZA=="
            return rows

        with patch.object(drill.sites, "upload", changed), \
                patch.object(drill.sites, "agreements", return_value=[{}]), \
                patch.object(drill.sites.launcher, "launch", side_effect=InterruptedError) as launch, \
                self.assertRaises(InterruptedError):
            drill.sites.install({}, "private", {role: {} for role in drill.sites.ROLES},
                                supervise=True, observer=observer)
        self.assertEqual(b64decode(launch.call_args.args[4]["observer.py"]), observer)

    @staticmethod
    def adapters():
        directory = Path(__file__).parent
        return {"adapters/channel.py": (directory/"adapters/channel.py").read_bytes(),
                "adapters/observer.py": (directory.parent/"installed/observer.py").read_bytes()}

    def test_archive_adapters_checked(self):
        self.assertTrue(hasattr(drill, "verify_adapters"))
        files = self.adapters()
        drill.verify_adapters(files)
        for name in files:
            with self.subTest(adapter=name), self.assertRaises(AssertionError):
                drill.verify_adapters(files | {name: b"changed"})

    def test_documented_signer(self):
        instructions = Path(__file__).with_name("operator.md").read_text()
        for token in ("HMAC-SHA-256", "rotate/", "current/", 'envelope(row, {"op": "status"}, "auditor", sign)'):
            self.assertIn(token, instructions, "missing signer contract "+token)

    def test_mismatched_publication_aborts_before_signing(self):
        with patch.object(build_release, "build", side_effect=(b"one", b"two")) as build, \
                patch.object(build_release.sandbox, "private_job") as signer, \
                self.assertRaisesRegex(seal.Refusal, "reproducibility"):
            build_release.release(SOURCE)
        self.assertEqual(build.call_count, 2)
        signer.assert_not_called()
