"""PD6 and PD7 fault boundaries. No state from these fixtures counts toward PD5."""
from contextlib import ExitStack
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from synthetic import Signer, fresh, module
from test_recovery import status


class Continuity(unittest.TestCase):
    def setUp(self):
        self.api = module(self, "recovery")

    def test_unsigned_notice_cannot_acknowledge(self):
        key = bytes.fromhex(fresh())
        alerts = []
        receiver = self.api.Monitor(key, alerts.append)
        receiver.sample(self.api.telemetry.sign(key, 0, status(storage=False)))
        self.assertFalse(receiver.acknowledge(alerts[0], "primary"))

    def test_signed_responder_scope_and_escalation(self):
        self.assertTrue(hasattr(self.api.Monitor, "receipt"))
        clock = self.enterContext(patch.object(self.api, "elapsed", return_value=1000))
        stack = self.enterContext(ExitStack())
        first, second = Signer(stack), Signer(stack)
        key = bytes.fromhex(fresh())
        alerts = []
        with self.assertRaises(ValueError):
            self.api.Monitor(key, alerts.append, first.public, first.public)
        def monitor():
            receiver = self.api.Monitor(key, alerts.append, first.public, second.public)
            receiver.sample(self.api.telemetry.sign(key, 0, status(storage=False)))
            return receiver
        stale = monitor()
        old = first.sign(stale.receipt(alerts[-1]))
        live = monitor()
        notice = alerts[-1]
        self.assertFalse(live.acknowledge(notice, old))
        self.assertFalse(live.acknowledge(notice, second.sign(live.receipt(notice))))
        primary = first.sign(live.receipt(notice))
        clock.return_value += 5000
        live.sample(None)
        backup = alerts[-1]
        self.assertEqual(backup["to"], "backup")
        self.assertFalse(live.acknowledge(notice, primary))
        proof = second.sign(live.receipt(backup))
        self.assertFalse(live.acknowledge(backup | {"cause": "cleanup"}, proof))
        self.assertTrue(live.acknowledge(backup, proof))
        self.assertFalse(live.acknowledge(backup, proof))

    def archive(self, extra=None, alter=None):
        buf = BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as archive:
            for name, data in (("PG_VERSION", b"15\n"), ("global", b""),
                               ("global/pg_control", b"control")):
                if extra == "missing" and name.endswith("/pg_control"):
                    continue
                member = tarfile.TarInfo(name)
                directory = name == "global"
                if alter and alter[0] == name:
                    directory, data = alter[1] is None, alter[1] or b""
                member.size = len(data)
                if directory:
                    member.type = tarfile.DIRTYPE
                archive.addfile(member, BytesIO(data))
            if extra not in (None, "missing"):
                member = tarfile.TarInfo(extra)
                if extra == "link":
                    member.type, member.linkname = tarfile.SYMTYPE, "../other"
                archive.addfile(member)
        return buf.getvalue()

    def test_control_files_must_exist_as_nonempty_regular_files(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for name, body in (("PG_VERSION", None), ("global/pg_control", None),
                           ("global/pg_control", b"")):
            raw = self.archive(alter=(name, body))
            checksum = sha256(raw).hexdigest()
            with self.assertRaises(ValueError):
                self.api.install_copy(root/"new", raw, checksum)
            self.assertFalse((root/"new").exists())

    def test_cold_image_confined_to_virgin_target(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        target = root/"new"
        raw = self.archive()
        self.api.install_copy(target, raw, sha256(raw).hexdigest())
        (target/"sentinel").write_bytes(b"keep")
        checksum = sha256(raw).hexdigest()
        with self.assertRaises(ValueError):
            self.api.install_copy(target, raw, checksum)
        self.assertEqual((target/"sentinel").read_bytes(), b"keep")
        raw = self.archive("../other")
        checksum = sha256(raw).hexdigest()
        with self.assertRaises(ValueError):
            self.api.install_copy(root/"second", raw, checksum)
        self.assertFalse((root/"other").exists())
        self.assertFalse((root/"second").exists())

    def test_reject_corrupt_duplicate_links_and_missing_control(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for i, mode in enumerate((None, "PG_VERSION", "link", "missing")):
            raw = self.archive(mode)
            expected = fresh() if mode is None else sha256(raw).hexdigest()
            destination = root/str(i)
            with self.assertRaises(ValueError):
                self.api.install_copy(destination, raw, expected)
            self.assertFalse((root/str(i)).exists())

    def test_interrupted_install_publishes_nothing_and_permits_clean_retry(self):
        import shutil
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        source = root / "src"
        (source/"global").mkdir(parents=True)
        (source/"PG_VERSION").write_bytes(b"15\n")
        (source/"global/pg_control").write_bytes(b"control")
        raw = self.api.cold_image(source)
        digest = sha256(raw).hexdigest()
        dest = root/"cluster"
        real = shutil.copyfileobj
        def interrupt(stream, out, *args, **kw):
            if Path(out.name).name == "pg_control":
                raise OSError()
            return real(stream, out, *args, **kw)
        with patch.object(shutil, "copyfileobj", side_effect=interrupt):
            with self.assertRaises(ValueError):
                self.api.install_copy(dest, raw, digest)
        self.assertFalse(dest.exists())
        self.assertEqual(list(root.iterdir()), [source])
        self.api.install_copy(dest, raw, digest)
        self.assertEqual((dest/"global/pg_control").read_bytes(), b"control")

    def test_writer_crash_is_not_a_lock_refusal(self):
        self.assertTrue(hasattr(self.api, "exclusive"))
        for code, refused in ((-9, True), (1, False), (127, True), (True, True), (0, True)):
            with self.assertRaises(ValueError):
                self.api.exclusive(code, refused)
        self.api.exclusive(1, True)

    def test_recovery_rejects_changed_or_replayed_transfer(self):
        self.assertTrue(hasattr(self.api, "Transfer"))
        image = self.api.Transfer()
        data = b"copy"
        with self.assertRaises(ValueError):
            image.take(0)
        with self.assertRaises(ValueError):
            image.put(1, data)
        image.put(0, data)
        with self.assertRaises(ValueError):
            image.put(0, data)
        scope = fresh()
        with self.assertRaises(ValueError):
            image.seal(scope)
        image.seal(sha256(data).hexdigest())
        with self.assertRaises(ValueError):
            image.put(1, data)
        self.assertEqual(image.take(0), data)
        with self.assertRaises(ValueError):
            image.take(0)
        image.discard()
        with self.assertRaises(ValueError):
            image.take(1)
