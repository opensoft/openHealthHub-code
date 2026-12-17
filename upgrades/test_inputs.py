"""Operator trust is distinct from the received artifacts."""
from pathlib import Path
import tempfile
from cases import Pair, seal, module, patch, SOURCE


class Upstream(Pair):
    def test_earlier_pair_requires_external_verification(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            with self.assertRaises(seal.Refusal):
                self.release.prior(root)
            (root/"openhealthhub-0.12.0.tar").write_bytes(self.archive())
            (root/"signer.der").write_bytes(b"wrong")
            (root/"signature").write_text("aa"*64)
            with self.assertRaises(seal.Refusal):
                self.release.prior(root)

    def test_authenticated_component_roles(self):
        meta, _ = self.release.inspect(self.archive())
        self.assertEqual(meta["schema"], {"recovery": 1, "plan": 1, "administration": "0.1.0",
                                          "upgrade": 1})
        self.assertEqual(meta["builder"], seal.BUILDER)
        self.assertEqual(meta["platform"], seal.RUNTIME)
        self.assertEqual(meta["lock"], seal.LOCK)
        self.assertLessEqual({"migration.py", "coordinator.py", "compatibility.py",
                         "progress.py", "rollback.py", "operator.md"}, self.files.keys())
        self.assertFalse(any("test" in name or "drill" in name for name in self.files))

    def test_pinned_source_and_binary(self):
        builder = module(self, "make_upgrade")
        with patch.object(builder.build_release, "read",
                          side_effect=lambda commit, name: name.removeprefix("upgrades/").encode()) as read, \
                patch.object(builder.build_release, "compile_once",
                             return_value={k: self.files[k] for k in (seal.BINARY, seal.NOTICES)}):
            self.assertEqual(builder.build(SOURCE), self.archive())
            self.assertTrue(all(c.args[0] == SOURCE for c in read.call_args_list))

    def test_checked_separate_signing_role(self):
        builder = module(self, "make_upgrade")
        with patch.object(builder.build_release, "read", return_value=b"signer"), \
                patch.object(builder.sandbox, "private_job", return_value=seal.encode(self.proof)) as job:
            self.assertEqual(builder.endorse(SOURCE, self.proof["digest"]), self.proof)
            job.assert_called_once_with("sign", b"signer", self.proof["digest"].encode())

    def test_wrong_proof_rejected(self):
        builder = module(self, "make_upgrade")
        with patch.object(builder, "build", return_value=self.archive()), \
                patch.object(builder, "endorse", return_value=self.proof):
            with self.assertRaises(seal.Refusal):
                builder.candidate(SOURCE)

    def test_legacy_publisher_refuses_relabelled_recovery(self):
        legacy = module(self, "build_release")
        with patch.object(legacy, "revision", return_value=SOURCE), \
                patch.object(legacy, "release", side_effect=seal.Refusal("wrong source")) as release:
            with self.assertRaises(seal.Refusal):
                legacy.publish()
            release.assert_not_called()
