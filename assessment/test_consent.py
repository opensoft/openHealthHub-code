"""Closed-loop synthetic patient authorization. No real credentials or endpoints."""
import importlib
import unittest
from unittest.mock import Mock

import assess

BASE = "/oauth2/default"
CALLBACK = assess.ORIGIN + "/callback"


class Consent(unittest.TestCase):
    def setUp(self):
        self.auth = importlib.import_module("consent")

    def test_code_requires_state_callback_and_no_errors(self):
        valid = CALLBACK + "?code=demo&state=expected"
        self.assertEqual(self.auth.callback(valid, "expected"), "demo")
        for value in (valid.replace("expected", "different"), valid + "&code=other",
                      valid + "&error=access_denied", valid.replace("https:", "http:"),
                      valid.replace("callback", "elsewhere"), valid + "&state=expected",
                      valid + "#other", valid.replace("127.0.0.1", "example.invalid")):
            with self.assertRaises(assess.Refused):
                self.auth.callback(value, "expected")

    def test_deny_is_not_a_grant(self):
        reply = CALLBACK + "?error=access_denied&state=expected"
        self.assertIsNone(self.auth.callback(reply, "expected", deny=True))
        for value in (reply + "&code=bad", reply.replace("access_denied", "invalid_scope"),
                      reply.replace("expected", "other")):
            with self.assertRaises(assess.Refused):
                self.auth.callback(value, "expected", deny=True)

    def test_patient_role_and_form_origin(self):
        form = ('<form id="userLogin" action="/oauth2/default/login" method="post">'
                '<input type="hidden" name="csrf_token_form" value="one">'
                '<button name="user_role" value="portal-api">Patient Login</button></form>')
        data = self.auth.login_form(form, "generated", "sample", "sample@example.invalid")
        self.assertEqual(data["user_role"], "portal-api")
        self.assertEqual(data["csrf_token_form"], "one")
        for invalid in (form.replace("portal-api", "api"), form.replace("one", ""),
                        form.replace('action="/', 'action="https://outside/')):
            with self.assertRaises(assess.Refused):
                self.auth.login_form(invalid, "generated", "sample", "sample@example.invalid")

    def test_consent_scopes_are_individually_selected(self):
        html = ('<form id="userLogin" action="/oauth2/default/device/code" method="post">'
                '<input type="hidden" name="csrf_token_form" value="two">'
                '<button name="proceed" value="1"></button><button name="deny" value="1"></button>')
        for scope in assess.registration()["scope"].split():
            html += f'<input type="hidden" name="scope[{scope}]" value="{scope}">'
        data = self.auth.consent_form(html + "</form>", False)
        self.assertEqual(data["proceed"], "1")
        self.assertNotIn("deny", data)
        self.assertEqual(self.auth.consent_form(html + "</form>", True),
                         {"deny": "1", "csrf_token_form": "two"})
        for invalid in (html.replace("Condition.r", "Condition.rs"),
                        html + '<input name="scope[offline_access]" value="offline_access" checked>',
                        html.replace("patient/Encounter.r", "user/Encounter.r")):
            with self.assertRaises(assess.Refused):
                self.auth.consent_form(invalid + "</form>", False)

    def test_scope_cards_use_only_read_actions(self):
        form = ('<form id="userLogin" action="/oauth2/default/device/code" method="post">'
                '<input type="hidden" name="csrf_token_form" value="once">'
                '<button name="proceed" value="1"></button>')
        for key in ("openid", "api:fhir", "launch/patient"):
            form += f'<input type="hidden" name="scope[{key}]" value="{key}">'
        for kind in assess.RESOURCES:
            form += f'<input name="grant[patient-{kind}][actions][]" type="checkbox" value="r" checked>'
        data = self.auth.consent_form(form + "</form>", False)
        self.assertEqual(data["grant[patient-Patient][actions][]"], "r")
        changed_actions = form.replace('value="r"', 'value="c"') + "</form>"
        with self.assertRaises(assess.Refused):
            self.auth.consent_form(changed_actions, False)

        categories = [
            "http://hl7.org/fhir/us/core/CodeSystem/condition-category|health-concern",
            "http://terminology.hl7.org/CodeSystem/condition-category|encounter-diagnosis",
            "http://terminology.hl7.org/CodeSystem/condition-category|problem-list-item",
        ]
        name = "grant[patient-Condition][categories][]"
        fields = [f'<input type="checkbox" name="{name}" value="{c}" checked>' for c in categories]
        data = self.auth.consent_form(form + "".join(fields) + "</form>", False)
        self.assertEqual(data[name], categories)
        changed = [fields[0].replace("health-concern", "other"), *fields[1:]]
        for subset in (fields[:2], fields + fields[:1], changed):
            incomplete = form + "".join(subset) + "</form>"
            with self.assertRaises(assess.Refused):
                self.auth.consent_form(incomplete, False)

    def test_bearer_is_bound_to_the_generated_patient(self):
        good = dict(patient="alpha", scope=assess.registration()["scope"],
                    token_type="Bearer", access_token="synthetic", expires_in=60)
        token = self.auth.grant(good, "alpha")
        self.assertEqual(token.subject, "alpha")
        self.assertNotIn("synthetic", repr(token))
        for change in ({"patient": "bravo"}, {"scope": good["scope"] + " user/Patient.r"},
                       {"scope": "patient/Patient.r"}, {"expires_in": 0}, {"access_token": ""},
                       {"refresh_token": "unexpected"}, {"token_type": "Basic"}):
            with self.assertRaises(assess.Refused):
                self.auth.grant({**good, **change}, "alpha")

    def test_openemr_response_scopes(self):
        clinical = set(assess.SCOPES)
        fields = clinical | {"openid", "launch/patient", "nonce"}
        data = dict(patient="alpha", token_type="Bearer", access_token="fixture", expires_in=60)
        for expected in (fields, fields - {"nonce"}):
            self.assertEqual(self.auth.grant(dict(data, scope=" ".join(expected)), "alpha").subject,
                             "alpha")
        for drift in (fields | {"offline_access"}, fields - {"patient/Condition.r"},
                      fields | {"api:oemr"}, fields | {"patient/Patient.rs"},
                      fields | {"patient/Patient.c"}, fields | {"user/Encounter.r"}):
            changed = dict(data, scope=" ".join(drift))
            with self.assertRaises(assess.Refused):
                self.auth.grant(changed, "alpha")

    def test_link_ends_after_success_before_use(self):
        token = self.auth.grant(dict(patient="alpha", scope=assess.registration()["scope"],
                                    token_type="Bearer", access_token="synthetic", expires_in=60),
                                "alpha")
        send = Mock(return_value=(200, b'{"resourceType":"Patient","id":"alpha"}', ""))
        reader = self.auth.Reader(token, send)
        self.assertGreaterEqual(reader.measure_link_loss(), 0)
        send.assert_called_once()
        self.assertIsNone(reader.current())

    def test_duplicate_or_incomplete_history_is_rejected(self):
        for rows in ([], [("a", "e")], [("a", "e"), ("a", "f")],
                     [("a", "e"), ("b", "e")], [("a", "e"), ("b", "../f")]):
            with self.assertRaises(assess.Refused):
                self.auth.histories(rows)
        self.auth.histories([("a", "e"), ("b", "f")])

    def test_read_is_bound_to_one_known_encounter_before_io(self):
        token = self.auth.grant(dict(patient="alpha", scope=assess.registration()["scope"],
                                    token_type="Bearer", access_token="fixture", expires_in=30),
                                "alpha")
        send = Mock(return_value=(200, b'{"resourceType":"Encounter","id":"other",'
                                      b'"subject":{"reference":"Patient/alpha"}}', ""))
        reader = self.auth.Reader(token, send, encounter="first")
        for resource, key in (("Encounter", "other"), ("Patient", "bravo")):
            with self.assertRaises(assess.Refused):
                reader.read(resource, key)
        send.assert_not_called()

    def test_expiry_during_get_prevents_use(self):
        from unittest.mock import patch
        with patch.object(self.auth.time, "monotonic", side_effect=[0, 29, 30]):
            token = self.auth.grant(dict(patient="alpha", scope=assess.registration()["scope"],
                                        token_type="Bearer", access_token="fixture", expires_in=30),
                                    "alpha")
            send = Mock(return_value=(200, b'{"resourceType":"Patient","id":"alpha"}', ""))
            reader = self.auth.Reader(token, send)
            with self.assertRaises(assess.Refused):
                reader.read("Patient", "alpha")
            send.assert_called_once()

    def test_bearer_never_sent_to_nonresource_endpoint(self):
        send = self.auth.transport(None, {"/apis/default/fhir/Patient/alpha"})
        with self.assertRaises(assess.Refused):
            send("POST", BASE + "/token", {}, bearer="synthetic")
        with self.assertRaises(assess.Refused):
            send("GET", "/apis/default/fhir/Patient/bravo", bearer="synthetic")

    def test_ended_link_refuses_use(self):
        token = self.auth.grant(dict(patient="alpha", scope=assess.registration()["scope"],
                                    token_type="Bearer", access_token="synthetic", expires_in=60),
                                "alpha")
        reader = self.auth.Reader(token, Mock())
        reader.end()
        with self.assertRaises(assess.Refused):
            reader.read("Patient", "alpha")
        reader.transport.assert_not_called()

    def test_only_known_patient_get_can_carry_bearer(self):
        allowed = {"/apis/default/fhir/Patient/alpha", "/apis/default/fhir/Encounter/visit"}
        for path in ("/apis/default/fhir/Patient", "/apis/default/fhir/Patient/bravo",
                     "/apis/default/fhir/Patient/alpha?x=1", BASE + "/token", "/callback"):
            self.assertFalse(self.auth.allowed_read(path, allowed))
        self.assertTrue(self.auth.allowed_read("/apis/default/fhir/Patient/alpha", allowed))

class Summary(unittest.TestCase):
    def test_unverified_aggregates_cannot_qualify(self):
        source = importlib.import_module("source")
        # Refuse evidence that omits the primary observations, swaps their types,
        # or could disclose a raw value.
        sample = {"authorized_histories": 2, "consent_denied": True, "link_ms": 0}
        for extra in ({}, {"subject": "discard"}, {"authorized_histories": 2.0}):
            with self.assertRaisesRegex(RuntimeError, "^unexpected-instance-output$"):
                source.result_summary({**sample, **extra})

    def test_distinct_evidence_required(self):
        source = importlib.import_module("source")
        summary = dict(installed=True, discovery=True, issuer_verified=True,
                       denied_without_grant=True, subjects=2, visits=2,
                       registration="registered", consent="authorized",
                       authorized_histories=2, consent_denied=True, link_ms=1)
        for field in summary:
            with self.assertRaises(RuntimeError):
                source.result_summary({**summary, field: None})
        for change in (dict(authorized_histories=1), dict(visits=2.0), dict(consent_denied=False),
                       dict(issuer_verified=False), dict(link_ms=True), dict(link_ms=-1)):
            with self.assertRaises(RuntimeError):
                source.result_summary({**summary, **change})
        result = source.result_summary(summary)
        self.assertEqual(result["report"]["results"]["identity"], ("supported", "distinct"))
        self.assertFalse(result["report"]["complete"])
        self.assertNotIn("permission", result["report"]["milliseconds"])
