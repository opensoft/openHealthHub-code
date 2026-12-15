"""Synthetic transport and first-read failures must not count as observations."""
from http.client import HTTPResponse
import io
import json
import time
import unittest
from unittest.mock import Mock, patch

import assess
import consent
import instance
import source


def reply(missing=0):
    body = json.dumps({"validationErrors": {
        "patient": "Patient-scoped access to this resource is not permitted."
    }}).encode()
    headers = f"HTTP/1.1 400 Bad Request\r\nContent-Length: {len(body) + missing}\r\n\r\n"
    response = HTTPResponse(Mock(makefile=Mock(return_value=io.BytesIO(headers.encode() + body))))
    response.begin()
    return response


class ResponseBoundary(unittest.TestCase):
    def setUp(self):
        self.person = dict(patient="a", visit="e", assertion="i")
        self.paths = consent.paths(self.person)
        self.path = consent.FHIR + "Provenance/Condition-PSK-i"

    def test_partial_body_never_earns_a_refusal(self):
        condition = dict(resourceType="Condition", id="i", subject={"reference": "Patient/a"},
                         encounter={"reference": "Encounter/e"})
        request = consent.transport(None, self.paths)
        token = consent.Grant("a", "synthetic", time.monotonic() + 60)
        for missing in (0, 1):
            with self.subTest(missing=missing), patch.object(consent, "HTTPSConnection") as client:
                response = reply(missing)
                self.addCleanup(response.close)
                client.return_value.getresponse.return_value = response

                def dispatch(method, path, *, bearer):
                    if path == self.path:
                        return request(method, path, bearer=bearer)
                    self.assertEqual(path, consent.FHIR + "Condition/i")
                    return 200, json.dumps(condition), ""

                reader = consent.Reader(token, dispatch, encounter="e", assertion="i")
                if missing:
                    with self.assertRaisesRegex(assess.Refused, "^transport$"):
                        reader.probe()
                    self.assertEqual(reader.provenance_refusals, 0)
                else:
                    self.assertEqual(reader.probe(), (condition, consent.Provenance.SCOPE_DENIED))
                    self.assertEqual(reader.provenance_refusals, 1)
                client.return_value.close.assert_called_once()

    def test_front_does_not_reframe_partial_response(self):
        for missing in (0, 1):
            with self.subTest(missing=missing), patch.object(instance.http.client, "HTTPConnection") as upstream:
                response = reply(missing)
                self.addCleanup(response.close)
                upstream.return_value.getresponse.return_value = response
                front = Mock(command="GET", path=self.path, headers={}, server=Mock(paths=self.paths))
                instance.Front.forward(front, None)
                if missing:
                    front.send_response.assert_not_called()
                    front.wfile.write.assert_not_called()
                    self.assertIs(front.close_connection, True)
                else:
                    front.send_response.assert_called_once_with(400)
                    front.wfile.write.assert_called_once()


class InitialReads(unittest.TestCase):
    def test_first_patient_and_encounter_failures_discard_all_credit(self):
        people = [dict(patient=s, visit="v"+s, assertion="i"+s) for s in ("a", "b")]
        metadata = dict(issuer=assess.ISSUER, authorization_endpoint=assess.ISSUER+"/authorize",
                        token_endpoint=assess.ISSUER+"/token", registration_endpoint=assess.ISSUER+"/registration")
        for first in ("Patient", "Encounter"):
            for failure, reason in (((200, json.dumps(dict(resourceType=first, id="other")), ""),
                                      "ambiguous"), (TimeoutError(), "transport")):
                with self.subTest(first=first, reason=reason):
                    self.check_initial(people, metadata, first, failure, reason)

    def check_initial(self, people, metadata, first, failure, reason):
        send = Mock(side_effect=[(200, '{"resourceType":"CapabilityStatement"}', ""),
                                 (200, json.dumps(metadata), ""), (401, "", ""), (401, "", ""),
                                 (201, '{"client_id":"test"}', "")])
        reader = Mock()
        if first == "Encounter":
            reader.side_effect = [(200, '{"resourceType":"Patient","id":"a"}', ""), failure]
        else:
            reader.side_effect = [failure]
        grant = consent.Grant("a", "synthetic", time.monotonic() + 60)
        with patch.object(consent, "transport", side_effect=[send, reader]), \
                patch.object(consent, "authorize", side_effect=[None, grant]), \
                patch.object(instance, "controls") as compare:
            status = instance.exercise(None, people, set())
        self.assertEqual(reader.call_args.args[1], consent.FHIR + first + ("/a" if first == "Patient" else "/va"))
        compare.assert_not_called()
        status["installed"] = True
        with patch.object(source, "observe_instance", return_value=source.result_summary(status)):
            outcome = source.exercise(None)
        self.assertEqual(outcome["disposition"], "inconclusive")
        self.assertFalse(outcome["assessment_complete"])
        self.assertFalse(outcome["clinical_eligible"])
        self.assertNotIn("authorized_histories", outcome)
        self.assertEqual(outcome["report"]["milliseconds"], {})
        self.assertEqual(set(outcome["report"]["results"].values()), {("unproven", reason)})
