"""PD9. Synthetic records cannot authorize publication, installation or activation."""
from copy import deepcopy
import unittest

from synthetic import fresh, module


class Decisions(unittest.TestCase):
    def setUp(self):
        self.api = module(self, "readiness")
        self.candidate = {name: fresh() for name in self.api.ARTIFACTS}
        self.candidate.update({name: fresh()[:40] for name in self.api.REVISIONS})
        self.scope = self.api.fingerprint(self.candidate)
        self.primary = fresh()
        self.independent = fresh()
        self.evidence = {}
        for gate in self.api.REQUIRED:
            reviewer = self.independent if gate == "security" else self.primary
            self.evidence[gate] = {"scope": self.scope, "outcome": "passed", "reviewer": reviewer,
                                       "proof": fresh(), "skipped": 0, "findings": 0, "threads": 0, "gaps": 0}
        self.providers = {name: {"scope": self.scope, "provider": name, "outcome": "passed", "proof": fresh(),
                                     "findings": 0, "required": False} for name in self.api.PROVIDERS}

    def report(self, site=None):
        return self.api.report(self.candidate, self.evidence, self.providers, site or {})

    def accepted(self, site):
        if hasattr(self.api, "acceptance_scope"):
            site["acceptance"] = {"scope": self.api.acceptance_scope(self.scope, site),
                                      "proof": fresh()}

    def test_simulation_never_substitutes_for_endurance(self):
        self.assertLessEqual({"timing_trial", "simulation", "automated_response", "turnover",
                              "abandonment"}, set(self.api.SYNTHETIC))
        self.assertNotIn("endurance", self.api.SYNTHETIC)
        self.evidence["endurance"] = self.evidence.pop("simulation")
        self.assertFalse(self.report()["qualified"])

    def test_held_gate_reasons_are_bounded(self):
        self.providers["Sourcery"]["findings"] = 1
        self.assertIn("Sourcery", self.report()["open_gates"])
        self.providers["Sourcery"]["findings"] = 0
        self.providers["Sourcery"]["proof"] = self.providers["SonarCloud"]["proof"]
        self.assertIn("duplicate_proof", self.report()["open_gates"])
        self.evidence["security"]["reviewer"] = self.primary
        self.assertIn("independence", self.report()["open_gates"])
        self.evidence["private-marker"] = {}
        self.assertIn("unknown_gate", self.report()["open_gates"])
        self.assertNotIn("private-marker", str(self.report()))
        self.providers["private-marker"] = {}
        self.assertIn("unknown_provider", self.report()["open_gates"])

    def test_equivalence_requires_known_primary(self):
        self.evidence.pop("review")
        self.providers["SonarCloud"].update(outcome="cancelled", alternative={
            "scope": self.scope, "provider": "SonarCloud", "reviewer": self.independent,
            "diagnostic": fresh(), "retry": fresh(), "coverage": fresh(), "decision": fresh(),
            "outcome": "equivalent", "gaps": 0, "findings": 0})
        self.assertFalse(self.report()["hosted"])

    def test_site_acceptance_precedes_installation_and_attendance_precedes_activation(self):
        site = {k: {"scope": self.scope, "proof": fresh()}
                for k in (*self.api.SITE, *self.api.ROUTE) if k != "installation"}
        self.accepted(site)
        self.assertTrue(self.report(site).get("site_acceptance"))
        self.assertFalse(self.report(site)["installation_evidence"])
        site["installation"] = {"scope": self.api.site_scope(self.scope, site), "proof": fresh()}
        site.pop("attendance", None)
        site["activation"]["scope"] = self.api.route_scope(self.scope, site)
        self.assertTrue(self.report(site)["installation_evidence"])
        self.assertFalse(self.report(site)["activation_evidence"])
        site["attendance"] = {"scope": self.scope, "proof": fresh()}
        self.assertFalse(self.report(site)["activation_evidence"])
        site["activation"]["scope"] = self.api.route_scope(self.scope, site)
        self.assertTrue(self.report(site)["activation_evidence"])
        site["region"]["proof"] = fresh()
        self.assertFalse(self.report(site)["site_acceptance"])
        self.accepted(site)
        self.assertFalse(self.report(site)["installation_evidence"])

    def test_duplicate_receipt_with_both_provider_names_correct(self):
        self.assertTrue(self.report()["hosted"])
        self.providers["Sourcery"]["proof"] = self.providers["SonarCloud"]["proof"]
        self.assertFalse(self.report()["hosted"])

    def test_provider_proofs_are_distinct_and_bound(self):
        self.providers["Sourcery"] = self.providers["SonarCloud"].copy()
        self.assertFalse(self.report()["hosted"])
        self.providers["Sourcery"]["proof"] = fresh()
        self.assertFalse(self.report()["hosted"])

    def test_decisions_bound_to_actual_target_and_other_proofs(self):
        site = {key: {"scope": self.scope, "proof": fresh()}
                for key in (*self.api.SITE, *self.api.ROUTE)}
        self.accepted(site)
        self.assertTrue(hasattr(self.api, "site_scope"))
        site["installation"]["scope"] = self.api.site_scope(self.scope, site)
        site["activation"]["scope"] = self.api.route_scope(self.scope, site)
        self.assertTrue(self.report(site)["activation_evidence"])
        for key in ("region", "target", "parties"):
            modified = site | {key: {"scope": self.scope, "proof": fresh()}}
            result = self.report(modified)
            self.assertTrue(result["qualified"])
            self.assertFalse(result["installation_evidence"] or result["activation_evidence"])
        alt = {"scope": self.scope, "provider": "SonarCloud", "reviewer": self.independent,
                   "diagnostic": fresh(), "retry": fresh(), "coverage": fresh(), "decision": fresh(),
                   "outcome": "equivalent", "gaps": 0, "findings": 0}
        self.providers["SonarCloud"].update(outcome="cancelled", alternative=alt)
        site["installation"]["proof"] = alt["decision"]
        self.assertFalse(self.report(site)["installation_evidence"])

    def test_changed_candidate_reopens_every_disposition(self):
        for key, old in self.candidate.items():
            self.candidate[key] = fresh()[:len(old)]
            self.assertFalse(self.report()["local"])
            self.assertFalse(self.report()["hosted"])
            self.candidate[key] = old

    def test_no_missing_or_substituted_coverage(self):
        for key in self.api.REQUIRED:
            row = self.evidence.pop(key)
            self.assertFalse(self.report()["qualified"])
            self.evidence[key] = row

    def test_each_scenario_required(self):
        ids = {k for k in self.evidence if k.startswith("PD")}
        expected = {f"PD{n}.{i}" for n, size in enumerate((3, 3, 4, 6, 9, 3, 3, 3, 3), 1)
                    for i in range(1, size+1)}
        self.assertEqual(ids, expected)
        for key in ids:
            self.evidence[key]["skipped"] = 1
            self.assertFalse(self.report()["synthetic"])
            self.evidence[key]["skipped"] = 0

    def test_no_self_assessment_or_duplicate_proof(self):
        self.evidence["security"]["reviewer"] = self.primary
        self.assertFalse(self.report()["local"])
        self.evidence["security"]["reviewer"] = self.independent
        self.evidence["security"]["proof"] = self.evidence["review"]["proof"]
        self.assertFalse(self.report()["qualified"])

    def test_every_open_issue_or_skipped_case_blocks(self):
        for change in ({"threads": 1}, {"findings": 1}, {"skipped": 1}, {"gaps": 1},
                       {"scope": fresh()}, {"outcome": "cancelled"}, {"threads": False},
                       {"raw": "private-marker"}):
            original = deepcopy(self.evidence["review"])
            self.evidence["review"].update(change)
            result = self.report()
            self.assertFalse(result["qualified"])
            self.assertNotIn("private-marker", str(result))
            self.evidence["review"] = original

    def test_unavailable_optional_provider_requires_all_evidence(self):
        row = self.providers["SonarCloud"]
        row["outcome"] = "cancelled"
        self.assertFalse(self.report()["hosted"])
        details = {"scope": self.scope, "provider": "SonarCloud", "reviewer": self.independent,
                       "diagnostic": fresh(), "retry": fresh(), "coverage": fresh(), "decision": fresh(),
                       "outcome": "equivalent", "gaps": 0, "findings": 0}
        row["alternative"] = details
        result = self.report()
        self.assertTrue(result["hosted"])
        self.assertEqual(result["limited"], ["SonarCloud"])
        for key in list(details):
            value = details.pop(key)
            self.assertFalse(self.report()["hosted"])
            details[key] = value
        for change in ({"reviewer": self.primary}, {"scope": fresh()},
                       {"provider": "Sourcery"}, {"gaps": 1}):
            row["alternative"] = details | change
            self.assertFalse(self.report()["hosted"])
        row["alternative"] = details
        row["required"] = True
        self.assertFalse(self.report()["hosted"])

    def test_cancellation_cannot_hide_finding_or_required_failure(self):
        for key in self.providers:
            self.providers[key]["findings"] = 1
            self.assertFalse(self.report()["hosted"])
            self.providers[key]["findings"] = 0
        self.evidence["private_pins"]["outcome"] = "failed"
        self.assertFalse(self.report()["hosted"])

    def test_site_dispositions_never_create_authority(self):
        result = self.report()
        self.assertTrue(result["qualified"])
        self.assertTrue(result["site_gaps"])
        self.assertFalse(result["installation_evidence"])
        self.assertFalse(result["activation_evidence"])
        site = {key: {"scope": self.scope, "proof": fresh()} for key in self.api.SITE}
        self.accepted(site)
        site["installation"]["scope"] = self.api.site_scope(self.scope, site)
        self.assertTrue(self.report(site)["installation_evidence"])
        self.assertFalse(self.report(site)["activation_evidence"])
        site.update({key: {"scope": self.scope, "proof": fresh()} for key in self.api.ROUTE})
        site["activation"]["scope"] = self.api.route_scope(self.scope, site)
        self.assertTrue(self.report(site)["activation_evidence"])
        held = self.report(site | {"private-marker": {"proof": fresh(), "scope": self.scope}})
        self.assertTrue(held["qualified"])
        self.assertIn("unknown_site_input", held["site_gaps"])
        self.assertNotIn("private-marker", str(held))
        self.assertFalse(held["site_acceptance"] or held["installation_evidence"]
                         or held["activation_evidence"])
        for key in list(site):
            row = site.pop(key)
            self.assertFalse(self.report(site)["activation_evidence"])
            site[key] = row
        site["activation"] = site["installation"]
        self.assertFalse(self.report(site)["activation_evidence"])
        self.assertFalse(self.report(site)["authorized"])
