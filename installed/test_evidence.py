"""Local negative controls for independent installed observations."""
import importlib
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent))


class Evidence(unittest.TestCase):
    def setUp(self):
        fixture = Mock()
        fixture.check.side_effect = self.assertTrue
        mocks = {n: Mock() for n in ("frappe", "frappe.utils", "frappe.utils.password", "siteio")}
        self.enterContext(patch.dict(sys.modules, mocks | {"fixture": fixture}))
        for name in ("committed", "ended", "fresh"):
            sys.modules.pop(name, None)
        cls = importlib.import_module("committed").Transactions
        t = self.tx = cls.__new__(cls)
        t.peer = Mock(role="chart", mapping_key="a" * 64)
        t.peer.gate.pair_id.return_value = "pair"
        t.channel = Mock(scope="one")
        t.channel.authorize.return_value = "revoked"
        t.encounters = ["visit"]
        t.fingerprint = lambda x: json.dumps(x, sort_keys=True)
        t.endpoint = Mock()
        self.sql = mocks["frappe"].db.sql

    def test_missing_witness_is_site_local(self):
        from tempfile import TemporaryDirectory
        t = self.tx
        with TemporaryDirectory() as site:
            path = t.peer.path = Path(site) / "fixture.json"
            t.peer.cfg = {"current_record": "initial"}
            original = {"ehr_exchange": t.peer.cfg}
            path.write_text(json.dumps(original))
            t.disturb("verification")
            target = Path(json.loads(path.read_text())["ehr_exchange"]["current_record"])
            self.assertEqual(target.parent, path.parent)
            self.assertFalse(target.exists() or target.is_symlink())
            self.assertTrue(t.disturb("restore"))
            self.assertEqual(json.loads(path.read_text()), original)
            self.assertEqual(list(path.parent.iterdir()), [path])

    def test_persisted_edges(self):
        t = self.tx
        old, new = [(t.fingerprint(("Encounter", "visit", v)),
                     t.fingerprint(("Condition", "visit-DX", v))) for v in (1, 2)]
        base = [(key, None, 1, 0, "content") for key in old]
        def rows(previous):
            return base + [(key, prior, 0, 0, "content") for key, prior in zip(new, previous)]
        self.sql.return_value = rows(old)
        self.assertEqual(t.history(0)["predecessors"], 2)
        for bad in (rows(old[::-1]), rows(new), rows(old[:1]*2),
                    [*base, *rows(old)[2:3], ("foreign", old[1], 0, 0, "content")]):
            self.sql.return_value = bad
            with self.subTest(), self.assertRaises(AssertionError):
                t.history(0)

    def test_post_identity(self):
        t = self.tx
        def substitute(method, body, **kwargs):
            t.source.return_value = {"message_id": "one", "source_event_id": body["event"],
                                     "encounter_ref": t.ref("Encounter", body["encounter"])}
            if field:
                t.source.return_value[field] = "other"
            return "one"
        t.endpoint.post.side_effect = substitute
        t.source = Mock()
        for operation in (t.sign, lambda v: t.sign(v, correction=True), lambda v: t.withdraw(v, True)):
            field = None
            self.assertEqual(operation(0)["message_id"], "one")
            for field in ("source_event_id", "encounter_ref", "message_id"):
                with self.subTest(field=field), self.assertRaises(AssertionError):
                    operation(0)

    def test_committed_original_receipt(self):
        t = self.tx
        t.peer.role = "practice"
        event = {"change": {"type": "withdrawal"}}
        final = {"change": {"type": "final"}}
        t.permit = event, final
        bound = ("issuer", "message", "content")
        signed = {"action": "read_final_facts"}
        stamp = "2026-12-16T05:00:00+00:00"
        t.publication = (final, bound, signed, stamp)

        def query(sql, args=None):
            if "SELECT content FROM ehr_receipts" in sql:
                return ((bound[2],),)
            if "FROM ehr_receipts" in sql:
                self.assertEqual(args, bound[:2])
                return ((*bound, json.dumps(outcome), accepted),)
            return ((1,),) if table and table in sql else ()
        self.sql.side_effect = query
        outcome, accepted, table = signed, stamp, None
        self.assertTrue(t.prior(event))
        for outcome, accepted, table in (({"retry": True}, stamp, None), (signed, "", None),
                                         (signed, stamp.replace("05:", "06:"), None),
                                         (signed, stamp, "ehr_pending_deliveries"),
                                         (signed, stamp, "ehr_expired_corrections"),
                                         (signed, stamp, "ehr_staged")):
            with self.subTest():
                self.assertFalse(t.prior(event))

    def test_settled_message(self):
        t = self.tx
        t.endpoint.finish.return_value = 1
        t.in_flight = {"source_event_id": "event", "message_id": "message"}
        # A different item was accepted. Total counts still appear correct.
        self.sql.return_value = ()
        with self.assertRaises(AssertionError):
            t.handle("finish", {"answer": "receipt"})
        t.in_flight = {"source_event_id": "event", "message_id": "message"}
        self.sql.return_value = (("accepted",),)
        self.assertEqual(t.handle("finish", {"answer": "receipt"}), 1)
        statement, args = self.sql.call_args.args
        self.assertIn("envelope IS NULL", statement)
        self.assertIn("accepted IS NOT NULL", statement)
        self.assertEqual(args, ("pair", "one", "event", "message"))


if __name__ == "__main__":
    unittest.main()
