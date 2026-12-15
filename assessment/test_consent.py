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
        with self.assertRaises(assess.Refused):
            self.auth.consent_form(form.replace('value="r"', 'value="c"') + "</form>", False)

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

    def test_duplicate_or_incomplete_history_is_rejected(self):
        for rows in ([], [("a", "e")], [("a", "e"), ("a", "f")],
                     [("a", "e"), ("b", "e")], [("a", "e"), ("b", "../f")]):
            with self.assertRaises(assess.Refused):
                self.auth.histories(rows)
        self.auth.histories([("a", "e"), ("b", "f")])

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
