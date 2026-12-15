"""Controlled observations only. These cases cannot qualify the running source."""
import importlib
import unittest
from dataclasses import replace
from unittest.mock import Mock

TYPES = ("Patient", "Encounter", "Condition", "Provenance")
SCOPES = frozenset("patient/" + k + ".r" for k in TYPES)
ISSUER = "https://127.0.0.1:9443/oauth2/default"
AUDIENCE = "https://127.0.0.1:9443/apis/default/fhir"


class Observer(unittest.TestCase):
    def setUp(self):
        self.a = importlib.import_module("assess")
        self.bound = self.a.Binding(self.a.RELEASE, ISSUER, AUDIENCE, "a", "l1", SCOPES)
        self.get = Mock(return_value={"resourceType": "Condition", "id": "fact",
                                      "subject": {"reference": "Patient/a"},
                                      "encounter": {"reference": "Encounter/visit"}})

    def check_read(self, current, reason):
        with self.assertRaisesRegex(self.a.Refused, "^" + reason + "$"):
            self.a.observe(self.bound, lambda: current, self.get, "Condition", "fact", "visit")
        self.get.assert_not_called()

    def test_release(self):
        self.check_read(replace(self.bound, release="8.6"), "binding")

    def test_issuer(self):
        self.check_read(replace(self.bound, issuer=ISSUER + "/other"), "binding")

    def test_audience(self):
        self.check_read(replace(self.bound, audience=AUDIENCE + "/other"), "binding")

    def test_subject(self):
        self.check_read(replace(self.bound, subject="b"), "binding")

    def test_rebound(self):
        self.check_read(replace(self.bound, link="l2"), "binding")

    def test_lost_link(self):
        self.check_read(None, "binding")

    def test_write(self):
        self.check_read(replace(self.bound, scopes=SCOPES | {"patient/Patient.c"}), "binding")

    def test_bulk(self):
        self.check_read(replace(self.bound, scopes=SCOPES | {"system/*.rs"}), "binding")

    def test_invalid_initial(self):
        for field in (dict(release="latest"), dict(scopes=SCOPES | {"user/*.rs"}),
                      dict(subject=""), dict(link=""), dict(issuer="https://localhost"),
                      dict(audience="https://example.invalid")):
            invalid = replace(self.bound, **field)
            with self.assertRaises(self.a.Refused):
                self.a.observe(invalid, lambda: invalid, self.get, "Patient", "a")
        self.get.assert_not_called()

    def test_two_distinct(self):
        for subject in ("a", "b"):
            current = replace(self.bound, subject=subject, link="link-" + subject)
            self.get.return_value = {"resourceType": "Patient", "id": subject}
            self.assertEqual(self.a.observe(current, lambda: current, self.get,
                                            "Patient", subject), self.get.return_value)
            self.get.assert_called_with(AUDIENCE + "/Patient/" + subject)

    def test_bad_references(self):
        for key, value in (("subject", "Patient/b"), ("subject", "https://other/Patient/a"),
                           ("encounter", "Encounter/other"), ("subject", None)):
            self.get.return_value[key] = {"reference": value}
            with self.assertRaises(self.a.Refused):
                self.a.observe(self.bound, lambda: self.bound, self.get, "Condition", "fact", "visit")
            self.get.return_value[key] = {"reference": "Patient/a" if key == "subject" else "Encounter/visit"}

    def test_provenance_requires_expected_encounter(self):
        target = dict(self.get.return_value, meta={"versionId": "2"})
        ref = "Condition/fact/_history/2"
        record = {"resourceType": "Provenance", "id": "p", "target": [{"reference": ref}]}
        self.get.side_effect = [target, record]
        with self.assertRaisesRegex(self.a.Refused, "^reference$"):
            self.a.observe(self.bound, lambda: self.bound, self.get, "Provenance", "p", ref)
        self.get.assert_not_called()

    def test_ambiguous_provenance(self):
        target = dict(self.get.return_value, meta={"versionId": "2"})
        ref = "Condition/fact/_history/2"
        record = {"resourceType": "Provenance", "id": "p", "target": [{"reference": ref}]}
        self.get.side_effect = [target, record]
        self.assertEqual(self.a.observe(self.bound, lambda: self.bound, self.get,
                                        "Provenance", "p", ref, encounter="visit"), record)
        self.get.reset_mock()
        self.get.side_effect = [target, dict(record, target=record["target"] * 2)]
        with self.assertRaises(self.a.Refused):
            self.a.observe(self.bound, lambda: self.bound, self.get, "Provenance", "p", ref,
                           encounter="visit")
        self.assertEqual(self.get.call_count, 2)

    def test_provenance_requires_verified_patient_target(self):
        ref = "Condition/fact/_history/2"
        target = dict(self.get.return_value, meta={"versionId": "2"})
        wrong = ({"resourceType": "Provenance"}, {"subject": {"reference": "Patient/b"}},
                 {"meta": {"versionId": "1"}}, {"encounter": {"reference": "Encounter/other"}},
                 {"encounter": None})
        for change in wrong:
            with self.subTest(change=change):
                row = dict(target, **change)
                if row["encounter"] is None:
                    del row["encounter"]
                read = Mock(return_value=row)
                with self.assertRaisesRegex(self.a.Refused, "^reference$"):
                    self.a.observe(self.bound, lambda: self.bound, read, "Provenance", "p", ref,
                                   encounter="visit")
                read.assert_called_once_with(AUDIENCE + "/Condition/fact")

    def test_uncertain_grant(self):
        current = Mock(side_effect=ValueError("private"))
        with self.assertRaisesRegex(self.a.Refused, "^binding$"):
            self.a.observe(self.bound, current, self.get, "Patient", "a")
        self.get.assert_not_called()

    def test_no_search_or_foreign_patient(self):
        for kind, key in [("Patient", "b"), ("Patient", "a?x"), ("Condition", ".."),
                          ("Condition", "a/b"), ("Bundle", "a")]:
            with self.assertRaises(self.a.Refused):
                self.a.observe(self.bound, lambda: self.bound, self.get, kind, key)
        self.get.assert_not_called()

    def test_permission_lost_during_read(self):
        grant = Mock(side_effect=[self.bound, None])
        with self.assertRaisesRegex(self.a.Refused, "^binding$"):
            self.a.observe(self.bound, grant, self.get, "Condition", "fact", "visit")
        self.assertEqual(grant.call_count, 2)

    def test_transport_uncertain(self):
        self.get.side_effect = TimeoutError("private")
        with self.assertRaisesRegex(self.a.Refused, "^transport$"):
            self.a.observe(self.bound, lambda: self.bound, self.get, "Condition", "fact", "visit")


class Comparisons(unittest.TestCase):
    def setUp(self):
        self.a = importlib.import_module("assess")
        self.before = self.a.Revision("a", "visit", "fact", "1")
        self.after = replace(self.before, version="2")
        self.target = self.a.Attestation(self.after, "clinician", True)
        self.history = self.a.History(self.before, self.after, self.after,
                                      self.before, frozenset({self.after}), True)

    def test_constant_status_version(self):
        self.assertEqual(self.a.signal("finished", "finished", True), "unsupported")
        self.assertEqual(self.a.signal("1", "1", True), "unsupported")

    def test_default_confirmation(self):
        self.assertEqual(self.a.signal("confirmed", "confirmed", True), "unsupported")

    def test_missing_control(self):
        for first, last, stable in [(None, "y", True), ("x", None, True), ("x", "y", False)]:
            self.assertEqual(self.a.signal(first, last, stable), "unproven")

    def test_exact_attestation(self):
        self.assertEqual(self.a.attest(self.after, "clinician", None, self.target, True), "supported")

    def test_generic_attribution(self):
        for target in (replace(self.target, actor="organization"), replace(self.target, exact=False),
                       replace(self.target, exact=1),
                       replace(self.target, revision=self.before), None):
            self.assertEqual(self.a.attest(self.after, "clinician", None, target, True), "unproven")

    def test_stale_attestation(self):
        self.assertNotEqual(self.a.attest(self.after, "clinician", self.target, self.target, True),
                            "supported")

    def test_exact_lineage_and_repeat(self):
        self.assertEqual(self.a.lineage(self.history, self.before, self.after, {self.after}),
                         ("supported", "supported"))

    def test_new_assertion_or_stale_repeat(self):
        for row in (replace(self.history, repeated=self.before),
                    replace(self.history, successor=replace(self.after, subject="b")),
                    replace(self.history, successor=replace(self.after, assertion="second")),
                    replace(self.history, successor=self.before)):
            self.assertNotIn("supported", self.a.lineage(row, self.before, self.after, {self.after}))

    def test_missing_predecessor(self):
        row = replace(self.history, predecessor=None)
        self.assertEqual(self.a.lineage(row, self.before, self.after, {self.after}),
                         ("unproven", "supported"))

    def test_absent_inactive_or_wrong_set(self):
        for row in (replace(self.history, withdrawn=None), replace(self.history, explicit=False),
                    replace(self.history, withdrawn=frozenset({self.before, self.after}))):
            self.assertEqual(self.a.lineage(row, self.before, self.after, {self.after}),
                             ("supported", "unproven"))


class Reporting(unittest.TestCase):
    def setUp(self):
        self.a = importlib.import_module("assess")

    def test_source_loss(self):
        self.assertEqual(self.a.loss(True, True, True, "denied", 1500, 2400),
                         ("supported", 900))
        self.assertEqual(self.a.loss(True, True, True, "allowed", 1500, 2400),
                         ("unsupported", 900))

    def test_outage_or_clock_rollback(self):
        for args in [(False, True, True, "denied", 1, 2), (True, False, True, "denied", 1, 2),
                     (True, True, False, "denied", 1, 2), (True, True, True, "error", 1, 2),
                     (True, True, True, "denied", 2, 1)]:
            self.assertEqual(self.a.loss(*args), ("unproven", None))

    def test_incomplete_never_qualifies(self):
        report = self.a.report({}, {}, False)
        self.assertFalse(report["complete"])
        self.assertEqual(len(report["results"]), 8)
        self.assertTrue(all(v == ("unproven", "missing-control") for v in report["results"].values()))

    def test_unsafe_report(self):
        for invalid in [{"patient-123": ("supported", "distinct")},
                        {"identity": ("supported", "patient-123")},
                        {"identity": ("patient-123", "distinct")}]:
            with self.assertRaisesRegex(self.a.Refused, "^output$"):
                self.a.report(invalid, {}, True)
        with self.assertRaises(self.a.Refused):
            self.a.report({}, {"link": "private"}, False)

    def test_no_completion_from_generic_results(self):
        rows, clocks = self.complete_controls()
        for capability in self.a.CAPABILITIES[1:6]:
            with self.subTest(capability=capability):
                generic = {**rows, capability: ("supported", "distinct")}
                self.assertFalse(self.a.report(generic, clocks, True)["complete"])

    def complete_controls(self):
        results = dict.fromkeys(self.a.CAPABILITIES[1:6], ("unsupported", "constant"))
        results.update(identity=("supported", "distinct"), permission=("supported", "denied"),
                       link=("supported", "denied"))
        clocks = {"link": 1, "permission": 2, "baseline": 3}
        self.assertTrue(self.a.report(results, clocks, True)["complete"])
        return results, clocks

    def test_cleanup_blocks_completion(self):
        results, clocks = self.complete_controls()
        self.assertFalse(self.a.report(results, clocks, False)["complete"])

    def test_interruption(self):
        source = importlib.import_module("source")
        cleanup = Mock(return_value=True)
        interrupted = Mock(side_effect=KeyboardInterrupt)
        with self.assertRaises(KeyboardInterrupt):
            source.guarded(interrupted, cleanup)
        cleanup.assert_called_once_with()

    def test_unverified_teardown(self):
        source = importlib.import_module("source")
        with self.assertRaisesRegex(RuntimeError, "^cleanup$"):
            source.guarded(lambda: 1, lambda: False)


class SourceGate(unittest.TestCase):
    def test_private_session_path(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory
        import instance
        with TemporaryDirectory() as directory:
            root = Path(directory)
            instance.prepare_storage(root)
            self.assertEqual((root / "sessions").stat().st_mode & 0o777, 0o700)
            config = (root / "php/socket.ini").read_text().splitlines()
            self.assertIn(f"session.save_path={root}/sessions", config)
            self.assertIn(f"mysqli.default_socket={root}/db.sock", config)
            self.assertIn(f"pdo_mysql.default_socket={root}/db.sock", config)

    def test_requires_private_worker_directory(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory
        import instance
        with TemporaryDirectory() as directory:
            root = Path(directory)
            root.chmod(0o755)
            with self.assertRaises(SystemExit):
                instance.prepare_storage(root)
            self.assertEqual(list(root.iterdir()), [])

    def test_no_collection_request(self):
        from pathlib import Path
        controller = Path(__file__).with_name("instance.py").read_text()
        self.assertNotIn('get("Patient")', controller)

    def test_discovery_requires_exact_issuer_and_endpoints(self):
        a = importlib.import_module("assess")
        metadata = {"issuer": ISSUER, "authorization_endpoint": ISSUER + "/authorize",
                    "token_endpoint": ISSUER + "/token", "registration_endpoint": ISSUER + "/registration"}
        self.assertTrue(a.verified_issuer(metadata))
        for key in metadata:
            self.assertFalse(a.verified_issuer({**metadata, key: "https://other"}))

    def test_consent_request_bound_to_patient_audience(self):
        a = importlib.import_module("assess")
        request, verifier = a.consent_request("test-client")
        self.assertEqual(request["aud"], AUDIENCE)
        self.assertEqual(request["redirect_uri"], a.ORIGIN + "/callback")
        self.assertEqual(request["scope"], a.registration()["scope"])
        self.assertEqual(request["code_challenge_method"], "S256")
        self.assertNotIn(verifier, request.values())
        self.assertNotEqual(request["state"], a.consent_request("test-client")[0]["state"])

    def test_consent_uses_browser_media_type(self):
        a = importlib.import_module("assess")
        self.assertEqual(a.accept("/oauth2/default/authorize?x=1"), "text/html")
        self.assertEqual(a.accept("/oauth2/default/registration"), "application/json")
        self.assertEqual(a.accept("/apis/default/fhir/metadata"), "application/fhir+json")

    def test_login_redirect_never_grants_access(self):
        a = importlib.import_module("assess")
        path = "/oauth2/default/provider/login"
        for target in (path, a.ORIGIN + path):
            self.assertEqual(a.login_redirect(307, target), "interaction-required")
        for target in ("//other" + path, "https://other" + path, path + "/more", "http://127.0.0.1:9443" + path):
            self.assertEqual(a.login_redirect(307, target), "redirect-unverified")

    def test_registration_is_minimal(self):
        a = importlib.import_module("assess")
        request = a.registration()
        self.assertEqual(set(request["scope"].split()), SCOPES | {"openid", "api:fhir", "launch/patient"})
        self.assertEqual(request["redirect_uris"], ["https://127.0.0.1:9443/callback"])
        self.assertEqual(request["application_type"], "public")
        self.assertNotIn("token_endpoint_auth_method", request)

    def test_registration_is_not_authority(self):
        a = importlib.import_module("assess")
        self.assertEqual(a.registration_result(201, {"client_id": "private"}), "registered")
        self.assertEqual(a.registration_result(400, {"error": "invalid_scope"}), "scope-refused")
        self.assertEqual(a.registration_result(400, {"error": "private"}), "rejected")
        self.assertEqual(a.registration_result(500, {}), "unavailable")
        self.assertEqual(a.registration_result(200, {"client_id": "private",
                                                     "scope": "system/*.rs"}), "scope-drift")

    def test_bad_archive_never_launches(self):
        source = importlib.import_module("source")
        from pathlib import Path
        invalid = Path(__file__)
        with self.assertRaisesRegex(ValueError, "^release$"):
            source.release(invalid)

    def test_no_mount_or_network(self):
        source = importlib.import_module("source")
        for arg in ("--read-only", "--network=none", "--cap-drop=ALL", "--init=false",
                    "--log-driver=none", "--rm", "--security-opt=no-new-privileges"):
            self.assertIn(arg, source.RUN)
        self.assertFalse(any(x.startswith(("--volume", "--mount", "--publish")) for x in source.RUN))


class Installation(unittest.TestCase):
    """Opt-in integration check. A missing grant must never look like a pass."""

    @classmethod
    def setUpClass(cls):
        import os
        if "OPENEMR_ARCHIVE" not in os.environ:
            raise unittest.SkipTest("requires separately verified release archive")
        from pathlib import Path
        source = importlib.import_module("source")
        cls.outcome = source.exercise(Path(os.environ["OPENEMR_ARCHIVE"]))

    def test_patient_authentication_and_consent(self):
        outcome = self.outcome
        self.assertEqual(outcome["consent"], "authorized")
        self.assertEqual(outcome["authorized_histories"], 2)
        self.assertTrue(outcome["consent_denied"])
        self.assertEqual(outcome["report"]["results"]["identity"], ("supported", "distinct"))
        self.assertTrue(outcome["removed"])

    def test_disposable_source(self):
        outcome = self.outcome
        self.assertTrue(outcome["installed"])
        self.assertTrue(outcome["discovery"])
        self.assertTrue(outcome["issuer_verified"])
        self.assertTrue(outcome["denied_without_grant"])
        self.assertEqual(outcome["subjects"], 2)
        self.assertEqual(outcome["visits"], 2)
        self.assertTrue(outcome["removed"])
        self.assertEqual(outcome["registration"], "registered")
        # The approved experiment can finish while the direct evidence gate stays closed.
        self.assertIs(outcome.get("assessment_complete"), True)
        self.assertEqual(outcome["disposition"], "ineligible")
        self.assertIs(outcome["clinical_eligible"], False)
        self.assertIs(outcome["report"]["complete"], False)
        self.assertEqual(outcome["targets"], 0)
        self.assertEqual(outcome["provenance_refusals"], 12)

    def test_scoped_clinical_controls(self):
        self.assertEqual(self.outcome.get("assertions"), 2)
        for key in ("finality", "confirmation", "correction", "withdrawal"):
            # Pinned surface only. A different signal requires a new comparison.
            self.assertEqual(self.outcome["report"]["results"][key], ("unsupported", "constant"))

    def test_local_mismatches_on_real_observations(self):
        # Two independently authorized subjects, six paired observations,
        # each checked for two wrong subjects and a wrong parent encounter.
        self.assertEqual(self.outcome.get("rejected_bindings"), 36)

    def test_patient_provenance_evidence(self):
        report = self.outcome["report"]
        if self.outcome.get("targets") == 0:
            self.assertEqual(report["results"]["provenance"], ("unproven", "patient-scope-denied"))
            self.assertFalse(report["complete"])
        else:
            self.assertEqual(self.outcome.get("targets"), 2)
            self.assertEqual(report["results"]["provenance"], ("unsupported", "constant"))

    def test_separate_permission_and_link_controls(self):
        report = self.outcome["report"]
        self.assertEqual(set(report["milliseconds"]), {"permission", "link", "baseline"})
        self.assertEqual(report["results"]["link"], ("supported", "denied"))
        self.assertEqual(report["results"]["permission"], ("supported", "denied"))
        self.assertTrue(self.outcome.get("unaffected"))
