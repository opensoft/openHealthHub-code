"""Synthetic comparisons never substitute for the opt-in release exercise."""
import importlib
import json
import time
import unittest
from dataclasses import replace
from unittest.mock import Mock

import assess
import consent


class Boundary(unittest.TestCase):
    def setUp(self):
        self.send = Mock()
        self.reader = consent.Reader(consent.Grant("a", "sample", time.monotonic()+60),
                                     self.send, encounter="e", assertion="i")
        self.condition = dict(resourceType="Condition", id="i", subject={"reference": "Patient/a"},
                              encounter={"reference": "Encounter/e"}, meta={"versionId": "1"})
        self.target = dict(resourceType="Provenance", id="Condition-PSK-i",
                           target=[{"reference": "Condition/i"}])

    def test_exact_routes(self):
        paths = consent.paths(dict(patient="a", visit="e", assertion="i"))
        for key in ("Condition/i", "Provenance/Condition-PSK-i"):
            self.assertTrue(consent.allowed_read(consent.FHIR+key, paths))
        for key in ("Condition/j", "Condition/i?x", "Condition", "Provenance/Condition-PSK-j",
                    "Condition/..", "Provenance/Condition-PSK-i/_history"):
            self.assertFalse(consent.allowed_read(consent.FHIR+key, paths))

    def test_negative_probe_does_not_relax_exact_observer(self):
        self.send.side_effect = [(200, json.dumps(row), "") for row in (self.condition, self.target)]
        self.assertEqual(self.reader.probe(), (self.condition, self.target))
        with self.assertRaises(assess.Refused):
            assess.observe(self.reader.binding, self.reader.current, Mock(), "Provenance",
                           "Condition-PSK-i", "Condition/i")

    def test_unavailable_provenance_is_no_target(self):
        denial = {"validationErrors": {"patient": "Patient-scoped access to this resource is not permitted."}}
        for status, body in ((400, denial), (400, {}), (200, None), (500, denial)):
            self.send.side_effect = [(200, json.dumps(self.condition), ""), (status, json.dumps(body), "")]
            if status == 400 and body == denial:
                self.assertEqual(self.reader.probe(), (self.condition, None))
            else:
                with self.assertRaises(assess.Refused):
                    self.reader.probe()

    def test_no_misattribution(self):
        for change in (dict(id="j"), dict(subject={"reference": "Patient/b"}),
                       dict(encounter={"reference": "Encounter/f"})):
            self.send.side_effect = [(200, json.dumps(dict(self.condition, **change)), "")]
            with self.assertRaises(assess.Refused):
                self.reader.probe()
        for target in ([], [{"reference": "Condition/j"}], self.target["target"]*2,
                       [{"reference": "Condition/i", "identifier": {}}]):
            self.send.side_effect = [(200, json.dumps(row), "") for row in
                                     (self.condition, dict(self.target, target=target))]
            with self.assertRaises(assess.Refused):
                self.reader.probe()

    def test_link_lost_during_target_read(self):
        def fetch(method, path, **kwargs):
            if "Provenance" in path:
                self.reader.end()
                return 200, json.dumps(self.target), ""
            return 200, json.dumps(self.condition), ""
        self.send.side_effect = fetch
        with self.assertRaisesRegex(assess.Refused, "binding"):
            self.reader.probe()

    def test_permission_only_explicit_decisions(self):
        for status in (401, 403):
            self.send.return_value = status, "", ""
            self.assertEqual(self.reader.permission(), "denied")
        for status in (302, 404, 500, 200):
            self.send.return_value = status, '{"resourceType":"Patient","id":"b"}', ""
            with self.assertRaises(assess.Refused):
                self.reader.permission()
        self.send.return_value = 200, '{"resourceType":"Patient","id":"a"}', ""
        self.assertEqual(self.reader.permission(), "allowed")
        self.reader.end()
        with self.assertRaises(assess.Refused):
            self.reader.permission()


class Comparisons(unittest.TestCase):
    def setUp(self):
        self.h = importlib.import_module("history")
        initial = self.h.Sample("finished", "1", "confirmed", "1", "A", "organization")
        corrected = replace(initial, code="B")
        self.sequence = [initial]*3 + [corrected]*2 + [replace(corrected, verification="entered-in-error")]
        self.control = [initial]*6

    def test_synthetic_title_is_a_control_not_a_coding(self):
        self.assertEqual(self.h.marker({"code": {"text": "Synthetic observation A"}}), "A")
        self.assertEqual(self.h.marker({"code": {"text": "Synthetic observation B"}}), "B")
        for value in ({"text": "other"}, {}, {"text": "Synthetic observation A", "coding": [{}]}):
            with self.assertRaises(assess.Refused):
                self.h.marker({"code": value})

    def test_nondistinguishing_signals(self):
        self.assertEqual(self.h.compare(self.sequence, self.control), dict.fromkeys(
            ("finality", "confirmation", "provenance", "correction", "withdrawal"), "constant"))

    def test_absent_target_does_not_prove_generic_authorship(self):
        result = self.h.compare([replace(row, actor=None) for row in self.sequence],
                                [replace(row, actor=None) for row in self.control])
        self.assertEqual(result["provenance"], "unavailable")
        self.assertEqual(result["correction"], "constant")

    def test_incomplete_comparison_cannot_qualify(self):
        cases = [(self.sequence[:-1], self.control),
                 (self.sequence, self.control[:-1]+[self.sequence[-1]])]
        for i, change in ((1, dict(status="in-progress")), (2, dict(verification="unknown")),
                          (3, dict(code="A")), (4, dict(version="2")),
                          (5, dict(verification="inactive")), (0, dict(actor="unknown"))):
            trial = list(self.sequence)
            trial[i] = replace(trial[i], **change)
            cases.append((trial, self.control))
        for sequence, control in cases:
            with self.assertRaises(assess.Refused):
                self.h.compare(sequence, control)


class Receipt(unittest.TestCase):
    def test_each_control_must_be_present_and_typed(self):
        import source
        summary = dict(installed=True, discovery=True, issuer_verified=True,
                       denied_without_grant=True, subjects=2, visits=2, registration="registered",
                       authorized_histories=2, consent="authorized", consent_denied=True, link_ms=0,
                       permission_ms=8, decision="denied", assertions=2, targets=2, unaffected=True,
                       compared=dict.fromkeys(assess.CAPABILITIES[1:6], "constant"))
        self.assertTrue(source.result_summary(summary)["report"]["complete"])
        rejected = dict(summary, targets=0, compared={**summary["compared"], "provenance": "unavailable"})
        partial = source.result_summary(rejected)["report"]
        self.assertFalse(partial["complete"])
        self.assertEqual(partial["results"]["provenance"], ("unproven", "missing-control"))
        for key in summary:
            with self.assertRaises(RuntimeError):
                source.result_summary({k: v for k, v in summary.items() if k != key})
        for change in (dict(subject="discard"), dict(permission_ms=True), dict(permission_ms=600001),
                       dict(verified=True), dict(unaffected=1), dict(compared={}),
                       dict(compared={**summary["compared"], "provenance": "exact"}),
                       dict(assertions=2.0), dict(targets=1), dict(decision="timeout")):
            with self.assertRaises(RuntimeError):
                source.result_summary({**summary, **change})
