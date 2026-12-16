"""Public-input release checks. The build and signing identities remain external."""
import hashlib
import importlib
import io
import json
from pathlib import Path
import subprocess
import tarfile
import tomllib
import unittest
from unittest import mock

HERE = Path(__file__).resolve().parent
CODE = HERE.parent
SOURCE = "deaf" * 10
BINARY = "bin/recovery"


def require_module(case, name):
    case.assertIsNotNone(importlib.util.find_spec(name), "missing distribution module " + name)
    return importlib.import_module(name)


def digest(blob):
    return hashlib.sha256(blob).hexdigest()


def raw(files):
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for path, content, mode, kind in files:
            member = tarfile.TarInfo(path)
            member.mode = mode
            member.type = kind
            member.size = len(content)
            tar.addfile(member, io.BytesIO(content))
    return data.getvalue()


def members(blob):
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r:") as tar:
        return [(entry.name, tar.extractfile(entry).read(), entry.mode, entry.type)
                for entry in tar]


class Release(unittest.TestCase):
    def setUp(self):
        self.seal = require_module(self, "seal")
        self.build = require_module(self, "build_release")
        self.files = {name: name.encode() for name in self.seal.FILES}
        self.archive = self.build.package(SOURCE, self.files)
        self.reject = self.seal.Refusal

    def test_identical_bytes(self):
        reversed_files = dict(reversed(list(self.files.items())))
        self.assertEqual(self.archive, self.build.package(SOURCE, reversed_files))
        rows = members(self.archive)
        self.assertEqual(rows, sorted(rows))
        self.assertEqual(raw(rows), self.archive)
        for name, _, mode, kind in rows:
            self.assertEqual(mode, 0o500 if name == BINARY else 0o400)
            self.assertEqual(kind, tarfile.REGTYPE)

    def test_inventory(self):
        manifest, files = self.seal.inspect_archive(self.archive)
        self.assertEqual(manifest["version"], "0.12.0")
        self.assertEqual(manifest["code"], SOURCE)
        self.assertEqual(files, self.files)
        self.assertEqual(manifest["sha256"], {k: digest(v) for k, v in files.items()})
        for key in ("platform", "toolchain", "contracts", "inputs", "schema",
                    "assembly", "specification", "restrictions"):
            self.assertTrue(manifest[key])

    def test_required_members(self):
        required = {BINARY, "notices.json", "operator.md", "seal.py", "service.py",
                    "install.py", "configuration.py", "migration.md", "supervision.json",
                    "schema.json", "example.json", "participant/client.py", "participant/session.py",
                    "adapters/observer.py", "adapters/channel.py", "exchange_admin/pyproject.toml"}
        self.assertTrue(required.issubset(self.files))
        for name in ("api.py", "broker.py", "session.py", "screen.js", "screen.css", "screen.html"):
            self.assertIn("exchange_admin/exchange_admin/" + name, self.files)
        self.assertEqual(set(self.files) - required,
                         {str(p.relative_to(CODE)) for p in
                          (CODE/"exchange_admin/exchange_admin").rglob("*") if p.is_file()
                          and "__pycache__" not in p.parts})

    def test_no_omission(self):
        for name in self.files:
            missing = {k: v for k, v in self.files.items() if k != name}
            with self.subTest(member=name), self.assertRaises(self.reject):
                self.build.package(SOURCE, missing)

    def test_narrow_distribution(self):
        for extra in ("site.sql", "patient.json", "open_chart/facts.py", "open_practice/app.py",
                      "probe.py", "rehearse.py", "controller.py", "transport.py", "private.pem",
                      "test_service.py", "evidence.log", "../arbitrary"):
            with self.subTest(member=extra), self.assertRaises(self.reject):
                self.build.package(SOURCE, self.files | {extra: b"unapproved"})

    def test_irregular_archive(self):
        rows = members(self.archive)
        for change in (rows[:-1], rows + [rows[0]], list(reversed(rows)),
                       [("../x", b"x", 0o400, tarfile.REGTYPE)] + rows,
                       [(rows[0][0], b"", 0o400, tarfile.SYMTYPE)] + rows[1:],
                       [(rows[0][0], b"", 0o400, tarfile.CHRTYPE)] + rows[1:],
                       [(rows[0][0], rows[0][1], 0o777, tarfile.REGTYPE)] + rows[1:]):
            packet = raw(change)
            with self.assertRaises(self.reject):
                self.seal.inspect_archive(packet)
        for blob in (self.archive + bytes(512), self.archive[:-10], b"malformed"):
            with self.assertRaises(self.reject):
                self.seal.inspect_archive(blob)

    def test_changed_files(self):
        rows = members(self.archive)
        for index, (name, value, mode, kind) in enumerate(rows):
            changed = rows.copy()
            changed[index] = (name, value+b"!", mode, kind)
            packet = raw(changed)
            with self.subTest(name=name), self.assertRaises(self.reject):
                self.seal.inspect_archive(packet)

    def test_conflicting_manifest(self):
        rows = members(self.archive)
        for index, (name, value, mode, kind) in enumerate(rows):
            if name != "manifest.json":
                continue
            for key in ("version", "platform", "contracts", "inputs", "toolchain", "schema"):
                changed = rows.copy()
                edit = json.loads(value) | {key: "substituted"}
                changed[index] = (name, self.seal.encode(edit), mode, kind)
                packet = raw(changed)
                with self.subTest(key=key), self.assertRaises(self.reject):
                    self.seal.inspect_archive(packet)
            return
        self.fail("missing manifest")

    def sign_fixture(self):
        response = subprocess.check_output(
            ["python3", "-IB", str(HERE/"signing.py")],
            input=digest(self.archive).encode(), timeout=8)
        return json.loads(response)

    def test_signer_and_approved_digest(self):
        first = self.sign_fixture()
        other = self.sign_fixture()
        self.assertNotEqual(first["signer"], other["signer"])
        self.assertEqual(set(first), {"signer", "signature", "digest"})
        self.assertEqual(first["digest"], digest(self.archive))
        self.assertEqual(self.seal.verify(self.archive, **first)[1], self.files)
        for key, value in (("signature", other["signature"]), ("signer", other["signer"]),
                           ("signer", "00"*44), ("digest", "01"*32)):
            with self.subTest(key=key), self.assertRaises(self.reject):
                self.seal.verify(self.archive, **(first | {key: value}))
        with self.assertRaisesRegex(self.reject, "digest"):
            self.seal.verify(self.archive + b"!", **first)

    def test_no_mutation_on_bad_digest(self):
        with mock.patch.object(subprocess, "run", side_effect=AssertionError):
            with self.assertRaisesRegex(self.reject, "digest"):
                self.seal.verify(self.archive, digest="a"*64, signer="", signature="")

    def test_offline_builder_policy(self):
        sandbox = require_module(self, "sandbox")
        for role in ("build", "sign", "target"):
            command = sandbox.profile(role)
            for required in ("--rm", "--pull=never", "--network=none", "--read-only",
                             "--cap-drop=ALL", "--security-opt=no-new-privileges",
                             "--user=65534:65534", "--pids-limit=256", "--log-driver=none"):
                self.assertIn(required, command)
            self.assertFalse({"--privileged", "--mount", "--volume", "-v", "-p"} & set(command))
        self.assertNotEqual(sandbox.profile("sign"), sandbox.profile("target"))

    def test_two_independent_compilers(self):
        with mock.patch.object(self.build, "compile_once",
                                        side_effect=[b"left", b"right"]) as compile_once:
            with self.assertRaisesRegex(self.reject, "reproducibility"):
                self.build.twice(SOURCE)
            self.assertEqual(compile_once.call_count, 2)


class AdministrationPackaging(unittest.TestCase):
    def test_all_assets_installable(self):
        meta = tomllib.loads((CODE/"exchange_admin/pyproject.toml").read_text())
        names = meta["tool"]["setuptools"]["package-data"]["exchange_admin"]
        self.assertEqual(set(names), {"modules.txt", "screen.html", "screen.css", "screen.js"})
