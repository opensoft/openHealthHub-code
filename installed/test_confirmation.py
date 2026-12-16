"""No acceptance from correlation errors, pending work or uncertain evidence."""
import importlib
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))


class Confirmation(unittest.TestCase):
    def setUp(self):
        self.assertTrue(Path(__file__).with_name("observer.py").exists(),
                        "missing independent practice observation")
        self.observer = importlib.import_module("observer")
        self.bound = ("issuer", "message", "binding")
        self.action = {"action": "read_final_facts"}
        self.record = (*self.bound, self.action, "2026-12-15T16:20:00+00:00")

    def valid(self, rows, **changes):
        fields = {"pending": False, "expired": False, "staged": False, "exact": True}
        return self.observer.confirmed(self.bound, self.action, rows, **(fields | changes))

    def test_count_matches_actual_notification(self):
        for kind, action in (("correction", "read_corrected_facts"),
                             ("withdrawal", "review_withdrawal")):
            change = {"type": kind, "targets": ["one", "two"]}
            positive = {"action": action, "count": 2}
            if kind == "withdrawal":
                positive.update(reason="withdrawn", reconcile=False)
            else:
                change["previous"] = ["prior", "other"]
            for count in (1, 3, True, 2):
                answer = dict(positive, count=count)
                row = (*self.bound, answer, self.record[-1])
                self.assertIs(self.observer.confirmed(
                    self.bound, answer, [row], pending=False, expired=False, staged=False,
                    exact=True, change=change), count == 2)

    def test_durable_counts(self):
        same = self.observer.effects
        observed = {"accepted": 1, "receipts": 1, "outbound": 0, "billing": 0, "batches": 0,
                        "events": 1, "deliveries": 1, "encounters": 1, "evidence": 0}
        before = dict(observed, accepted=0, receipts=0, outbound=1)
        self.assertTrue(same(before, observed))
        for field in observed:
            for diff in (-1, 1):
                self.assertFalse(same(before, dict(observed, **{field: observed[field]+diff})))
        self.assertFalse(same(before, dict(observed, accepted=True)))
        self.assertFalse(same(before, dict(observed, unexpected=0)))

    def test_exact(self):
        self.assertIs(self.valid([self.record]), True)

    def test_unexpected_or_unbound_outcome(self):
        for outcome in (dict(self.action, retry=True), dict(self.action, reconcile=True),
                        dict(self.action, extra=0), {}, None, {"action": "unknown"}):
            row = (*self.bound, outcome, self.record[-1])
            self.assertIs(self.observer.confirmed(self.bound, outcome, [row],
                          pending=False, expired=False, staged=False, exact=True), False)

    def test_pending_or_conflicting(self):
        for changes in ({"pending": True}, {"expired": True}, {"staged": True}, {"exact": False}):
            self.assertIs(self.valid([self.record], **changes), False)
        for rows in ([], [self.record]*2):
            self.assertIs(self.valid(rows), False)

    def test_versions_at_release(self):
        self.assertTrue(hasattr(self.observer, "same_versions"), "release pointer comparison missing")
        match = self.observer.same_versions
        target = {"kind": "Encounter", "ref": "one", "version": 2}
        other = {"kind": "Condition", "ref": "two", "version": 2}
        self.assertTrue(match([target, other], [other, target]))
        for actual in ([target], [target, target], [target, dict(other, version=1)],
                       [target, dict(other, ref="other")], [target, other, other]):
            self.assertFalse(match([target, other], actual))
        self.assertFalse(match([], []))

    def test_only_intended_first_attempt(self):
        guard = self.observer.first_attempt
        valid = ("new", "ready", 0, 90)
        self.assertTrue(guard("new", [valid], 100))
        for rows in ([], [("other", "ready", 0, 10), valid],
                     [("prior", "ready", 1, 101), valid], [("new", "sending", 1, 90)],
                     [("new", "ready", 1, 90)], [("new", "ready", 0, 101)]):
            self.assertFalse(guard("new", rows, 100))

    def test_scoped_projection(self):
        project = self.observer.opaque
        value = project("a"*64, "Condition", "SYN-reference")
        self.assertNotIn("SYN", value)
        self.assertEqual(value, project("a"*64, "Condition", "SYN-reference"))
        self.assertNotEqual(value, project("a"*64, "Encounter", "SYN-reference"))
        self.assertNotEqual(value, project("b"*64, "Condition", "SYN-reference"))
        self.assertNotEqual(value, project("a"*64, "Condition", "SYN-other"))

    def test_mapping_survives_rotation(self):
        from unittest.mock import Mock, patch
        modules = {n: Mock() for n in ("frappe", "frappe.utils", "frappe.utils.password",
                                      "fixture", "siteio")}
        with patch.dict(sys.modules, modules):
            source = importlib.import_module("committed").Transactions
            peer = Mock(cfg={"transport_key": "1"*64}, mapping_key="a"*64)
            instance = Mock(peer=peer)
            before = source.ref(instance, "delivery", "same")
            peer.cfg["transport_key"] = "2"*64
            self.assertEqual(before, source.ref(instance, "delivery", "same"))
            peer.mapping_key = "b"*64
            self.assertNotEqual(before, source.ref(instance, "delivery", "same"))

    def test_complete_withdrawal(self):
        verify = self.observer.retired
        expected = {"one", "two"}
        a, b = ("one", 1, 1), ("two", 1, 1)
        self.assertTrue(verify(expected, [a, b]))
        for bad in ([a], [a, a], [a, b, ("foreign", 1, 1)], [a, ("two", 0, 0)],
                    [a, ("two", 1, 0)], [a, ("foreign", 1, 1)]):
            self.assertFalse(verify(expected, bad))

    def test_read_only_adds_one_nonce(self):
        original = {("hub", "item", "a"), ("peers", "effect", "b")}
        one = ("witness", "consumed", "c")
        valid = original | {one}
        verify = self.observer.read_only
        self.assertTrue(verify(original, valid))
        for wrong in (original, {one}, valid | {("hub", "packet", "d")},
                      valid | {("witness", "consumed", "e")},
                      {one, ("hub", "item", "changed"), ("peers", "effect", "b")}):
            self.assertFalse(verify(original, wrong))

    def test_preserve_saved_review(self):
        self.assertFalse(self.observer.preserved({"cases":"old", "evidence":"one"},
                                                  {"cases":"new", "evidence":"one"}))
        self.assertFalse(self.observer.preserved({"cases":"old", "evidence":"one"},
                                                  {"cases":"old", "evidence":"two"}))

    def test_restore_preserves_newer_authority(self):
        import tempfile
        import json
        from unittest.mock import Mock, patch
        with patch.dict(sys.modules, {"fixture": Mock(), "siteio": Mock()}), tempfile.TemporaryDirectory() as tmp:
            fresh = importlib.import_module("fresh").Fresh()
            path = Path(tmp)/"fixture.json"
            fresh.peer = Mock(path=path, cfg={"transport_key": "initial"}, role="chart")
            path.write_text(json.dumps({"ehr_exchange": fresh.peer.cfg}))
            fresh.disturb("key")
            path.write_text(json.dumps({"ehr_exchange": {"transport_key": "later"}}))
            self.assertFalse(fresh.disturb("restore"))
            self.assertIn("later", path.read_text())

    def test_exact_native_reason(self):
        from unittest.mock import Mock, patch
        from uuid import uuid4
        fixture = Mock()
        fixture.check.side_effect = self.assertTrue
        harness = {name: Mock() for name in ("frappe", "frappe.utils", "frappe.utils.password",
                                              "siteio")}
        with patch.dict(sys.modules, harness | {"fixture": fixture}):
            installed = importlib.import_module("committed")
            source = Mock()
            source.wire.RETRACT = "retract"
            source.pointer.side_effect = lambda p: p
            payload = {"resource_refs": [{"kind": "Encounter", "ref": "visit", "version": 1}],
                           "retraction_reason": "withdrawn"}
            msg = {"message_type": "retract", "message_id": str(uuid4()), "payload": payload}
            project = installed.Transactions.project
            self.assertEqual(project(source, msg)["change"].get("reason"), "withdrawn")
            payload["retraction_reason"] = "entered_in_error"
            with self.assertRaises(AssertionError):
                project(source, msg)
            del payload["retraction_reason"]
            with self.assertRaises(AssertionError):
                project(source, msg)

    def test_wrong_identity(self):
        for n in range(3):
            row = list(self.record)
            row[n] = "foreign"
            self.assertIs(self.valid([tuple(row)]), False)

    def test_unconfirmed(self):
        for partial in ({"retry": True}, {"reconcile": True}, {"action": "read_corrected_facts"}):
            self.assertIs(self.valid([(*self.bound, self.action | partial, self.record[-1])]), False)
        for value in (None, "", "2026-12-15", "unknown"):
            self.assertIs(self.valid([(*self.bound, self.action, value)]), False)


if __name__ == "__main__":
    unittest.main()
