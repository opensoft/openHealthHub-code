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


class ImagePreflight(unittest.TestCase):
    def test_assessment_preflight_requires_expiry_and_removal(self):
        armed = b"Watchdog armed with disposable canaries"
        for status, marker, left in [(0, armed, b""), (137, b"", b""), (137, armed, b"remaining")]:
            with self.subTest(status=status, marker=marker, left=left):
                with patch.object(source.subprocess, "run", return_value=Mock(returncode=status, stdout=marker)), \
                        patch.object(source, "removed", return_value=True), \
                        patch.object(source.time, "monotonic", side_effect=[0, 6]), \
                        patch.object(source.time, "sleep"), \
                        patch.object(source.subprocess, "check_output", return_value=left):
                    with self.assertRaisesRegex(RuntimeError, "^preflight$"):
                        source.preflight()

    def test_assessment_preflight_uses_both_namespaces(self):
        probe = Mock(returncode=137, stdout=b"Watchdog armed with disposable canaries")
        normal = Mock(returncode=0, stdout=b"")
        with patch.object(source.subprocess, "run", side_effect=[probe, normal]) as launch, \
                patch.object(source, "removed", return_value=True) as cleanup, \
                patch.object(source.time, "monotonic", side_effect=[0, 6, 6, 7]), \
                patch.object(source.subprocess, "check_output", return_value=b""):
            source.preflight()
        commands = [c.args[0] for c in launch.call_args_list]
        self.assertEqual(len(commands), 2)
        self.assertIn("abandon", commands[0])
        self.assertNotIn("abandon", commands[1])
        names = []
        for command in commands:
            self.assertIn(source.IMAGE, command)
            self.assertEqual(command[:len(source.RUN)], source.RUN)
            names.append(command[command.index("--name") + 1])
        self.assertNotEqual(*names)
        self.assertEqual([c.args[0] for c in cleanup.call_args_list], names)


class ObserverBoundary(unittest.TestCase):
    def setUp(self):
        self.populate_check()

    def populate_check(self):
        self.check = instance.ObserverCheck(instance.ROOT)
        self.check("socket.connect", (None, ("127.0.0.1", 9443)))
        self.check("socket.connect", (None, ("127.0.0.1", 9080)))
        for stage in ("sign", "confirm", "correct", "withdraw", "revoke"):
            self.apply(stage)

    def apply(self, stage):
        self.check("subprocess.Popen", ("php", ["php", str(instance.ROOT / "fixture.php"), stage]))

    def test_complete_control_sequence(self):
        self.assertTrue(self.check.complete())
        self.apply("withdraw")
        self.assertFalse(self.check.complete())

    def test_unexpected_file_activity_is_not_evidence(self):
        for path in ("data/fixture", "controller", "records", "openemr-8.6.0/example"):
            with self.subTest(path=path):
                self.populate_check()
                self.check("open", (str(instance.ROOT / path),))
                self.assertFalse(self.check.complete())

    def test_unexpected_socket_activity_is_not_evidence(self):
        self.check("socket.connect", (None, str(instance.ROOT / "db.sock")))
        self.assertFalse(self.check.complete())

    def test_order_and_loopback_are_required(self):
        self.check = instance.ObserverCheck(instance.ROOT)
        for stage in ("confirm", "sign", "correct", "withdraw", "revoke"):
            self.apply(stage)
        self.assertFalse(self.check.complete())
        for port in (9443, 9080):
            self.check("socket.connect", (None, ("127.0.0.1", port)))
        self.assertFalse(self.check.complete())


class WorkerControl(unittest.TestCase):
    def test_controller_does_not_absorb_process_exit(self):
        stop = SystemExit(2)
        with patch.object(instance.sp, "run", side_effect=stop):
            with self.assertRaises(SystemExit) as caught:
                instance.apply("sign")
        self.assertIs(caught.exception, stop)

    def test_failed_control_remains_inconclusive(self):
        for status, body in ((47, b"verified"), (0, b"unverified")):
            with self.subTest(status=status):
                child = Mock(returncode=status, stdout=body, stderr=b"discard")
                with patch.object(instance.sp, "run", return_value=child):
                    with self.assertRaisesRegex(assess.Refused, "^control$"):
                        instance.apply("sign")

    def test_controller_stops_before_reporting_on_exit(self):
        readers = [Mock(), Mock()]
        with patch.object(instance.history, "exercise", side_effect=SystemExit(2)):
            controller = Mock()
            with self.assertRaises(SystemExit):
                instance.controls(readers, controller, "client")
        for reader in readers:
            reader.read.assert_not_called()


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
    def test_conflicting_patient_grant_discards_initial_evidence(self):
        def other_patient(*args):
            return consent.grant({"patient": "other"}, "a")

        with patch.object(instance, "authorized_histories", side_effect=other_patient):
            status = instance.exercise(None, [], set())
        self.assert_inconclusive(status, "ambiguous")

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
        self.assert_inconclusive(status, reason)

    def assert_inconclusive(self, status, reason):
        status["installed"] = True
        with patch.object(source, "observe_instance", return_value=source.result_summary(status)):
            outcome = source.exercise(None)
        self.assertEqual(outcome["disposition"], "inconclusive")
        self.assertFalse(outcome["assessment_complete"])
        self.assertFalse(outcome["clinical_eligible"])
        self.assertNotIn("authorized_histories", outcome)
        self.assertEqual(outcome["report"]["milliseconds"], {})
        self.assertEqual(set(outcome["report"]["results"].values()), {("unproven", reason)})
