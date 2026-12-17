"""Verify the controller actually binds ownership and the Rust measurement."""
from types import SimpleNamespace
import os

from cases import Plans, module, patch, seal


class Stage(Plans):
    def setUp(self):
        super().setUp()
        self.c = module(self, "coordinator")
        self.m = module(self, "migration")
        self.plan_data = self.plan()

    def test_deny_foreign_snapshot(self):
        names = ["witness", "checkpoint", "owner", "cluster"]
        measured = {name: self.evidence[name] for name in names}
        self.c.observed(self.plan_data, measured, self.facts, 500)
        for name in names:
            with self.assertRaises(seal.Refusal):
                self.c.observed(self.plan_data, measured | {name: "aa"*32}, self.facts, 500)
        with self.assertRaises(seal.Refusal):
            self.c.observed(self.plan_data, measured, self.plan_data["to"], 500)

    def test_inventory_from_files(self):
        actual = self.c.components(self.identity, self.target, 2, self.files[seal.BINARY], True)
        self.assertEqual(actual, self.plan_data["to"])
        for value in (b"wrong", b"", b"previous"):
            with self.assertRaises(seal.Refusal):
                self.c.components(self.identity, self.target, 2, value, True)

    def test_private_ledger_probe(self):
        boot = SimpleNamespace(boot={"secret": [13]*32})
        output = SimpleNamespace(stdout=b'{"migrated":true}\n', returncode=0)
        expected = {"plan": seal.digest_of(seal.encode(self.plan_data)), "revision": 23, "generation": 2,
                    "apply": True}
        with patch.object(self.m, "invoke", return_value=output) as call:
            result = self.m.inspect(boot, self.files[seal.BINARY], self.plan_data, True)
            args = call.call_args.args
            self.assertEqual(args, (self.files[seal.BINARY],
                                   seal.encode(boot.boot)+b"\n"+seal.encode(expected)+b"\n"))
            self.assertTrue(result["migrated"])
            output.returncode = 1
            with self.assertRaises(seal.Refusal):
                self.m.inspect(boot, self.files[seal.BINARY], self.plan_data, True)

    def test_private_protocol_failures(self):
        boot = SimpleNamespace(boot={})
        for bad in (b"", b"{}", b"{}\n{}\n", b"x"*2048, b'{"migrated":0}\n'):
            output = SimpleNamespace(stdout=bad, returncode=0)
            with patch.object(self.m, "invoke", return_value=output), self.assertRaises(seal.Refusal):
                self.m.inspect(boot, self.files[seal.BINARY], self.plan_data, True)

    def test_only_verified_additive_layout(self):
        for bad in (b"0 0 0", b"base/5/1|../other", b"base/5/1|0", b"/a|8192"):
            with self.assertRaises(seal.Refusal):
                self.m.relation(bad)
        self.assertEqual(self.m.relation(b"base/5/16988|8192\n"), {"base/5/16988": 8192})

    def test_rebind_is_exclusive_and_irreversible_by_legacy(self):
        install = self.c.install
        key = os.urandom(32)
        old = install.Ownership(key)
        old_resources = {"inventory": "ee"*32, "previous": None}
        old_marker = old.encode("installed", old_resources)
        new = self.c.transfer_key(key, self.plan_data)
        changed = self.c.rebind(old, new, old_marker)
        with self.assertRaises(seal.Refusal):
            old.decode(changed)
        self.assertEqual(install.Ownership(new).decode(changed),
                         ("installed", old_resources | {"previous": seal.digest_of(old_marker)}))
        record = old.encode("reserved", old_resources)
        with self.assertRaises(seal.Refusal):
            self.c.rebind(old, new, record)

    def test_transaction_rechecks_deadline_before_commit(self):
        from pathlib import Path
        code = Path(__file__).resolve().parents[1]
        source = (code/"durable-delivery/src/bin/recovery/upgrade.rs").read_text()
        barrier = source.rfind("state.transition_inventory()?")
        self.assertGreater(barrier, source.rfind("tx.query_one("))
        self.assertLess(barrier, source.rfind("tx.commit()?"))
