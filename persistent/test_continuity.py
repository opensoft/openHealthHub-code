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

    def test_cold_image_confined_to_virgin_target(self):
        self.assertTrue(hasattr(self.api, "install_copy"))
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        archive = BytesIO()
        with tarfile.open(fileobj=archive, mode="w:gz") as stream:
            stream.addfile(tarfile.TarInfo("../other"))
        raw = archive.getvalue()
        with self.assertRaises(ValueError):
            self.api.install_copy(root/"new", raw, sha256(raw).hexdigest())
        self.assertFalse((root/"other").exists())
        with self.assertRaises(ValueError):
            self.api.install_copy(root, raw, fresh())

    def test_reject_corrupt_duplicate_links_and_missing_control(self):
        self.assertTrue(hasattr(self.api, "install_copy"))
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for i, mode in enumerate(("digest", "duplicate", "link", "missing")):
            archive = BytesIO()
            with tarfile.open(fileobj=archive, mode="w:gz") as stream:
                item = tarfile.TarInfo("PG_VERSION")
                if mode == "link":
                    item.type, item.linkname = tarfile.SYMTYPE, "/tmp"
                stream.addfile(item)
                if mode == "duplicate":
                    stream.addfile(item)
            raw = archive.getvalue()
            expected = fresh() if mode == "digest" else sha256(raw).hexdigest()
            with self.assertRaises(ValueError):
                self.api.install_copy(root/str(i), raw, expected)
            self.assertFalse((root/str(i)).exists())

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
        with self.assertRaises(ValueError):
            image.seal(fresh())
        image.seal(sha256(data).hexdigest())
        with self.assertRaises(ValueError):
            image.put(1, data)
        self.assertEqual(image.take(0), data)
        with self.assertRaises(ValueError):
            image.take(0)
        image.discard()
        with self.assertRaises(ValueError):
            image.take(1)
