"""Acceptance tests for the negative 006 outcome. No offline row qualifies a source."""
import json
import unittest
from unittest.mock import Mock, patch

import assess
import source


def receipt():
    compared = dict.fromkeys(assess.CAPABILITIES[1:6], "constant")
    compared["provenance"] = "patient-scope-denied"
    return dict(installed=True, discovery=True, issuer_verified=True, denied_without_grant=True,
                subjects=2, visits=2, registration="registered", authorized_histories=2,
                consent="authorized", consent_denied=True, assertions=2, rejected_bindings=36,
                targets=0, trial_refusals=6, control_refusals=6, compared=compared,
                unaffected=True, decision="denied", link_ms=0, baseline_ms=1, permission_ms=2)


class Disposition(unittest.TestCase):
    def run_receipt(self, status, *, cleaned=True, returncode=0):
        data = status if isinstance(status, bytes) else json.dumps(status).encode()
        process = Mock(stdout=data, returncode=returncode)
        with patch.object(source, "release", return_value=b""), \
                patch.object(source.subprocess, "run", return_value=process), \
                patch.object(source, "removed", return_value=cleaned):
            return source.exercise(None)

    def assert_inconclusive(self, outcome):
        self.assertIs(outcome["assessment_complete"], False)
        self.assertEqual(outcome["disposition"], "inconclusive")
        self.assertIs(outcome["clinical_eligible"], False)
        self.assertEqual(source.exit_code(outcome), 2)

    def test_negative_conclusion_does_not_supply_clinical_evidence(self):
        result = self.run_receipt(receipt())
        self.assertIs(result["assessment_complete"], True)
        self.assertEqual(result["disposition"], "ineligible")
        self.assertIs(result["clinical_eligible"], False)
        self.assertEqual(result["provenance_refusals"], 12)
        self.assertEqual(result["targets"], 0)
        self.assertIs(result["report"]["complete"], False)
        self.assertEqual(result["report"]["results"]["provenance"],
                         ("unproven", "patient-scope-denied"))
        self.assertEqual(source.exit_code(result), 0)

    def test_each_history_requires_six_observed_refusals(self):
        for trial, control in ((5, 7), (7, 5), (5, 6), (None, 6), (6, False), (6.0, 6), (6, "6")):
            invalid = dict(receipt(), trial_refusals=trial, control_refusals=control)
            with self.subTest(trial=trial, control=control), self.assertRaises(RuntimeError):
                self.run_receipt(invalid)
        for field in ("trial_refusals", "control_refusals", "baseline_ms", "unaffected",
                      "decision", "consent_denied", "targets", "rejected_bindings"):
            row = receipt()
            del row[field]
            with self.subTest(field=field), self.assertRaises(RuntimeError):
                self.run_receipt(row)

    def test_changed_release_cannot_inherit_the_decision(self):
        with patch.object(assess, "RELEASE", "0" * 64):
            self.assert_inconclusive(self.run_receipt(receipt()))

    def test_unavailable_and_readable_targets_do_not_reproduce_a_refusal(self):
        for targets, label in ((0, "unavailable"), (2, "constant")):
            row = receipt()
            row.update(targets=targets)
            row["compared"]["provenance"] = label
            del row["trial_refusals"], row["control_refusals"]
            result = self.run_receipt(row)
            self.assert_inconclusive(result)
            self.assertIs(result["report"]["complete"], targets == 2)

    def test_interruption_and_incomplete_permission_do_not_count(self):
        self.assert_inconclusive(self.run_receipt(receipt(), returncode=90))
        self.assert_inconclusive(self.run_receipt(dict(receipt(), decision="allowed")))
        row = receipt()
        for field in ("decision", "permission_ms", "unaffected"):
            del row[field]
        row.update(stopped="permission", reason="transport")
        self.assert_inconclusive(self.run_receipt(row))

    def test_worker_cannot_supply_a_decision_or_attest_to_its_own_cleanup(self):
        for change in (dict(assessment_complete=True), dict(disposition="ineligible"),
                       dict(clinical_eligible=True), dict(removed=True), dict(targets=2)):
            invalid = dict(receipt(), **change)
            with self.assertRaises(RuntimeError):
                self.run_receipt(invalid)
        for cleaned in (False, None, 1):
            row = receipt()
            with self.assertRaisesRegex(RuntimeError, "^cleanup$"):
                self.run_receipt(row, cleaned=cleaned)

    def test_conflicting_counts_or_evidence_are_rejected(self):
        raw = json.dumps(receipt())
        for field in ('"trial_refusals"', '"provenance"'):
            duplicate = raw.replace(field, field + ': null, ' + field).encode()
            with self.assertRaisesRegex(RuntimeError, "^unexpected-instance-output$"):
                self.run_receipt(duplicate)

    def test_duplicate_verdict_never_becomes_readable_evidence(self):
        row = receipt()
        del row["trial_refusals"], row["control_refusals"]
        row["targets"] = 2
        row["compared"]["provenance"] = "constant"
        raw = json.dumps(row).replace('"provenance":', '"provenance": "unavailable", "provenance":')
        duplicate = raw.encode()
        with self.assertRaisesRegex(RuntimeError, "^unexpected-instance-output$"):
            self.run_receipt(duplicate)

    def test_cleanup_requires_boolean_verification(self):
        with self.assertRaisesRegex(RuntimeError, "^cleanup$"):
            source.guarded(lambda: None, lambda: 1)

    def test_denial_label_alone_cannot_conclude_the_assessment(self):
        row = receipt()
        del row["trial_refusals"], row["control_refusals"]
        with self.assertRaises(RuntimeError):
            self.run_receipt(row)
