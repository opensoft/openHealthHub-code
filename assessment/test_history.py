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
        self.reader = consent.Reader(consent.Grant("a", "sample", time.monotonic() + 60),
                                     self.send, encounter="e", assertion="i")
        self.condition = dict(resourceType="Condition", id="i", subject={"reference": "Patient/a"},
                              encounter={"reference": "Encounter/e"}, meta={"versionId": "1"})
        self.target = dict(resourceType="Provenance", id="Condition-PSK-i",
                           target=[{"reference": "Condition/i"}])

    def test_exact_routes(self):
        paths = consent.paths(dict(patient="a", visit="e", assertion="i"))
        for key in ("Condition/i", "Provenance/Condition-PSK-i"):
            self.assertTrue(consent.allowed_read(consent.FHIR + key, paths))
        for key in ("Condition/j", "Condition/i?x", "Condition", "Provenance/Condition-PSK-j",
                    "Condition/..", "Provenance/Condition-PSK-i/_history"):
            self.assertFalse(consent.allowed_read(consent.FHIR + key, paths))

    def test_negative_probe_does_not_relax_exact_observer(self):
        self.send.side_effect = [(200, json.dumps(row), "") for row in (self.condition, self.target)]
        self.assertEqual(self.reader.probe(), (self.condition, self.target))
        get = Mock()
        with self.assertRaises(assess.Refused):
            assess.observe(self.reader.binding, self.reader.current, get, "Provenance",
                           "Condition-PSK-i", "Condition/i")

    def test_unavailable_provenance_is_no_target(self):
        denial = {"validationErrors": {"patient": "Patient-scoped access to this resource is not permitted."}}
        self.assertEqual(self.reader.provenance_refusals, 0)
        for status, body in ((400, denial), (400, {}), (200, None), (500, denial)):
            self.send.side_effect = [(200, json.dumps(self.condition), ""), (status, json.dumps(body), "")]
            if status == 400 and body == denial:
                self.assertEqual(self.reader.probe(), (self.condition, consent.Provenance.SCOPE_DENIED))
            else:
                with self.assertRaises(assess.Refused):
                    self.reader.probe()

        self.assertEqual(self.reader.provenance_refusals, 1)

    def test_ended_binding_does_not_count_even_an_exact_refusal(self):
        def reply(method, path, **kwargs):
            if "/Provenance/" in path:
                self.reader.end()
                return 400, json.dumps({"validationErrors": {
                    "patient": "Patient-scoped access to this resource is not permitted."}}), ""
            return 200, json.dumps(self.condition), ""
        self.send.side_effect = reply
        with self.assertRaisesRegex(assess.Refused, "^binding$"):
            self.reader.probe()
        self.assertEqual(self.reader.provenance_refusals, 0)

    def test_mismatches_checked_locally_for_each_authorized_pair(self):
        from unittest.mock import patch
        import history
        other = consent.Reader(consent.Grant("b", "second", time.monotonic() + 60),
                               Mock(), encounter="f", assertion="j")
        visit = dict(resourceType="Encounter", id="e", subject={"reference": "Patient/a"})
        args = (self.reader, other, visit, self.condition)
        self.assertEqual(history.reject_mismatches(*args), 3)
        self.send.assert_not_called()
        other.transport.assert_not_called()
        for i in range(3):
            outcomes = [False] * 3
            outcomes[i] = True
            with patch.object(assess, "belongs", side_effect=outcomes):
                with self.assertRaisesRegex(assess.Refused, "reference"):
                    history.reject_mismatches(*args)
        other.end()
        with self.assertRaisesRegex(assess.Refused, "binding"):
            history.reject_mismatches(*args)

    def test_no_misattribution(self):
        for change in (dict(id="j"), dict(subject={"reference": "Patient/b"}),
                       dict(encounter={"reference": "Encounter/f"})):
            self.send.side_effect = [(200, json.dumps(dict(self.condition, **change)), "")]
            with self.assertRaises(assess.Refused):
                self.reader.probe()
        for target in ([], [{"reference": "Condition/j"}], self.target["target"] * 2,
                       [{"reference": "Condition/i", "identifier": {}}]):
            self.send.side_effect = [(200, json.dumps(row), "") for row in
                                     (self.condition, dict(self.target, target=target))]
            with self.assertRaises(assess.Refused):
                self.reader.probe()

    def test_conflicting_type_or_duplicate_members(self):
        for kind in ("Patient", "Encounter", "Condition"):
            ref = kind + "/a"
            self.assertTrue(assess.reference({"reference": ref, "type": kind}, ref))
            self.assertFalse(assess.reference({"reference": ref, "type": "Group"}, ref))

    def test_duplicate_response_members(self):
        raw = json.dumps(self.condition)
        for bad in (raw.replace('"subject":', '"subject": {}, "subject":'),
                    raw.replace('"Patient/a"', '"Patient/b","reference":"Patient/a"')):
            payload = bad.encode()
            with self.assertRaises(assess.Refused):
                consent.decode(payload)
        self.assertEqual(consent.decode(raw), self.condition)

    def test_link_lost_during_target_read(self):
        def fetch(method, path, **kwargs):
            if "Provenance" in path:
                self.reader.end()
                return 200, json.dumps(self.target), ""
            return 200, json.dumps(self.condition), ""
        self.send.side_effect = fetch
        with self.assertRaisesRegex(assess.Refused, "binding"):
            self.reader.probe()

    def test_late_patient_mismatch_cancels_prior_evidence(self):
        import instance
        from unittest.mock import patch
        self.send.side_effect = [(200, '{"resourceType":"Patient","id":"a"}', ""),
                                 (200, '{"resourceType":"Patient","id":"b"}', "")]
        other = Mock()
        comparison = dict.fromkeys(assess.CAPABILITIES[1:6], "constant")
        with patch.object(instance.history, "exercise", return_value=(comparison, 36)), \
                patch.object(consent.Reader, "measure_link_loss", return_value=0):
            worker = instance.controls([self.reader, other], Mock(), "client")
        self.assertEqual(worker, {"stopped": "identity", "reason": "ambiguous"})
        self.assertIsNone(self.reader.current())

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
        initial = self.h.Sample("finished", "1", "confirmed", "1", "A", ("Organization/a",))
        corrected = replace(initial, code="B")
        self.sequence = [initial]*3 + [corrected]*2 + [replace(corrected, verification="entered-in-error")]
        self.control = [initial]*6

    def test_synthetic_title_is_a_control_not_a_coding(self):
        self.assertEqual(self.h.marker({"code": {"text": "Synthetic observation A"}}), "A")
        self.assertEqual(self.h.marker({"code": {"text": "Synthetic observation B"}}), "B")
        for value in ({"text": "other"}, {}, {"text": "Synthetic observation A", "coding": [{}]}):
            with self.assertRaises(assess.Refused):
                self.h.marker({"code": value})

    def test_verification_system_must_match(self):
        field = {"code": "confirmed", "system": "http://terminology.hl7.org/CodeSystem/condition-ver-status"}
        for value in ({"code": "confirmed"}, dict(field, system="other"), None):
            with self.assertRaises(assess.Refused):
                self.h.coding({"verificationStatus": {"coding": [value]}}, "verificationStatus")
        self.assertEqual(self.h.coding({"verificationStatus": {"coding": [field]}},
                                       "verificationStatus"), "confirmed")

    def test_changed_organization_disqualifies_control(self):
        def agent(ref):
            return {"who": {"reference": "Organization/" + ref}}
        who = self.h.organization({"agent": [agent("a")]})
        trial = [replace(row, actor=who) for row in self.sequence]
        for changed in ([agent("b")], [agent("a"), agent("a")]):
            control = [replace(row, actor=who) for row in self.control]
            control[3] = replace(control[3], actor=self.h.organization({"agent": changed}))
            with self.assertRaises(assess.Refused):
                self.h.compare(trial, control)

    def test_nondistinguishing_signals(self):
        self.assertEqual(self.h.compare(self.sequence, self.control), dict.fromkeys(
            ("finality", "confirmation", "provenance", "correction", "withdrawal"), "constant"))

    def test_absent_target_does_not_prove_generic_authorship(self):
        result = self.h.compare([replace(row, actor=None) for row in self.sequence],
                                [replace(row, actor=None) for row in self.control])
        self.assertEqual(result["provenance"], "unavailable")
        self.assertEqual(result["correction"], "constant")

    def test_repeated_patient_refusal_requires_every_observation(self):
        refused = consent.Provenance.SCOPE_DENIED
        trial = [replace(row, actor=refused) for row in self.sequence]
        control = [replace(row, actor=refused) for row in self.control]
        self.assertEqual(self.h.compare(trial, control)["provenance"], "patient-scope-denied")
        for rows in (trial, control):
            for i, sample in enumerate(rows):
                rows[i] = replace(sample, actor=None)
                with self.assertRaises(assess.Refused):
                    self.h.compare(trial, control)
                rows[i] = sample

    def test_source_order_and_unchanged_reader(self):
        from unittest.mock import patch
        readers, events = [Mock(), Mock()], []
        samples = iter(zip(self.sequence, self.control))
        pairs = iter(row for pair in samples for row in pair)

        def observe(reader, other):
            self.assertIsNot(reader, other)
            events.append(readers.index(reader))
            return next(pairs), 3
        with patch.object(self.h, "sample", side_effect=observe), patch.object(assess, "check"):
            _, count = self.h.exercise(readers, events.append)
        self.assertEqual(count, 36)
        self.assertEqual(events, [0, 1, "sign", 0, 1, "confirm", 0, 1, "correct", 0, 1, 0, 1,
                                  "withdraw", 0, 1])

    def test_incomplete_comparison_cannot_qualify(self):
        cases = [(self.sequence[:-1], self.control),
                 (self.sequence, self.control[:-1]+[self.sequence[-1]])]
        for i, change in ((1, dict(status="in-progress")), (2, dict(verification="unknown")),
                          (3, dict(code="A")), (4, dict(version="2")),
                          (5, dict(verification="inactive")), (0, dict(actor=("Organization/b",)))):
            trial = list(self.sequence)
            trial[i] = replace(trial[i], **change)
            cases.append((trial, self.control))
        for sequence, control in cases:
            with self.assertRaises(assess.Refused):
                self.h.compare(sequence, control)


class Receipt(unittest.TestCase):
    def test_archive_digest_does_not_require_a_second_whole_copy(self):
        import source
        from unittest.mock import patch
        from pathlib import Path
        from tempfile import TemporaryDirectory
        with TemporaryDirectory() as folder:
            archive = Path(folder) / "openemr-8.6.0.tar.gz"
            with archive.open("wb") as stream:
                stream.truncate(231252857)
            with patch.object(source, "ARCHIVE", archive, create=True), \
                    patch.object(Path, "read_bytes") as read_all, \
                    patch.object(source.hashlib, "file_digest") as digest, \
                    patch.object(source.subprocess, "run") as docker:
                digest.return_value.hexdigest.return_value = "0" * 64
                with self.assertRaisesRegex(ValueError, "^release$"):
                    source.exercise(archive)
            read_all.assert_not_called()
            docker.assert_not_called()
            digest.assert_called_once()
            self.assertTrue(digest.call_args.args[0].closed)

    def test_refusal_reason_is_scoped_to_unproven_provenance(self):
        row = ("unproven", "patient-scope-denied")
        class Label(str):
            pass
        label = Label("patient-scope-denied")
        with self.assertRaises(assess.Refused):
            assess.report({"provenance": ("unproven", label)}, {}, True)
        report = assess.report({"provenance": row}, {}, True)
        self.assertFalse(report["complete"])
        self.assertEqual(report["results"]["provenance"], row)
        for key in set(assess.CAPABILITIES) - {"provenance"}:
            with self.assertRaises(assess.Refused):
                assess.report({key: row}, {}, True)

    def test_stopped_worker_never_discloses_diagnostics(self):
        import source
        from unittest.mock import patch
        for stage in (142, 1):
            proc = Mock(returncode=stage, stdout=b"discard", stderr=b"discard")
            with patch.object(source, "release", return_value=b""), \
                    patch.object(source.subprocess, "run", return_value=proc), \
                    patch.object(source, "removed", return_value=True):
                result = source.exercise(None)
            self.assertNotIn("discard", str(result))
            self.assertFalse(result["report"]["complete"])
            self.assertEqual(len(result["report"]["results"]), 8)
            self.assertEqual(result["report"]["milliseconds"], {})

    def test_reference_failure_removes_identity_credit(self):
        import source
        import instance
        from unittest.mock import patch
        summary = dict(installed=True, discovery=True, issuer_verified=True,
                       denied_without_grant=True, subjects=2, visits=2, registration="registered",
                       authorized_histories=2, consent="authorized", consent_denied=True)
        for reason in ("reference", "binding"):
            with patch.object(instance.history, "exercise", side_effect=assess.Refused(reason)):
                worker = instance.controls([Mock(), Mock()], Mock(), "client")
            result = source.result_summary({**summary, **worker})["report"]
            self.assertEqual(result["results"]["identity"], ("unproven", "ambiguous"))
            self.assertFalse(result["complete"])
            self.assertFalse(result["milliseconds"])
            self.assertNotIn("supported", [item[0] for item in result["results"].values()])

    def test_missing_read_and_permission_control(self):
        import source
        import instance
        from unittest.mock import patch
        summary = dict(installed=True, discovery=True, issuer_verified=True,
                       denied_without_grant=True, subjects=2, visits=2, registration="registered",
                       authorized_histories=2, consent="authorized", consent_denied=True)
        first, second = Mock(), Mock()
        first.permission.side_effect = TimeoutError("discard")
        for stage in ("history", "permission"):
            comparison = dict.fromkeys(assess.CAPABILITIES[1:6], "constant")
            with patch.object(instance.history, "exercise", return_value=(comparison, 36),
                              side_effect=assess.Refused("control-history") if stage == "history" else None), \
                    patch.object(consent.Reader, "measure_link_loss", return_value=1), \
                    patch.object(instance.time, "monotonic_ns", side_effect=(0, 2_000_000, 5_000_000)):
                worker = instance.controls([first, second], Mock(), "client")
            result = source.result_summary({**summary, **worker})
            self.assertNotIn("discard", str(result))
            report = result["report"]
            self.assertFalse(report["complete"])
            self.assertEqual(report["results"]["identity"], ("supported", "distinct"))
            self.assertEqual(report["results"]["permission"][0], "unproven")
            self.assertNotIn("permission", report["milliseconds"])
            if stage == "permission":
                self.assertEqual(report["results"]["permission"][1], "transport")
                self.assertEqual(report["milliseconds"], {"link": 1, "baseline": 2})
                self.assertEqual(report["results"]["finality"], ("unsupported", "constant"))

    def test_three_clocks(self):
        import instance
        from unittest.mock import patch
        first, other = Mock(), Mock()
        first.permission.return_value = "denied"
        with patch.object(instance.history, "exercise", return_value=({"provenance": "unavailable"}, 36)), \
                patch.object(consent.Reader, "measure_link_loss", return_value=0), \
                patch.object(instance.time, "monotonic_ns", side_effect=(0, 3000000, 8000000, 13000000)):
            receipt = instance.controls([first, other], Mock(), "client")
        self.assertEqual([receipt[k] for k in ("baseline_ms", "permission_ms", "link_ms")], [3, 5, 0])

    def test_interruption_cleanup_binds_instance_and_rechecks(self):
        import source
        from unittest.mock import patch
        for persistent in (True, False):
            with patch.object(source, "release", return_value=b""), \
                    patch.object(source.subprocess, "run", side_effect=[KeyboardInterrupt()] + [None]*20) as run, \
                    patch.object(source.subprocess, "check_output") as listed, patch.object(source.time, "sleep"):
                listed.side_effect = ["fixture-id"] * 20 if persistent else ["fixture-id", ""]
                with self.assertRaises(RuntimeError if persistent else KeyboardInterrupt):
                    source.exercise(None)
                launch = run.call_args_list[0].args[0]
                name = launch[launch.index("--name")+1]
                self.assertIn("ohh.assessment=" + name, launch)
                for call in listed.call_args_list:
                    self.assertIn("name=^/" + name + "$", call.args[0])
                    self.assertIn("label=ohh.assessment=" + name, call.args[0])
                self.assertGreaterEqual(listed.call_count, 2)
                self.assertEqual(run.call_args_list[1].args[0], ["docker", "rm", "-f", "fixture-id"])

    def test_cleanup_failure_is_closed_and_launch_timeout_is_redacted(self):
        import source
        import subprocess as sp
        from unittest.mock import patch
        with patch.object(source, "release", return_value=b""), \
                patch.object(source.subprocess, "run", side_effect=sp.TimeoutExpired("discard", 1)) as run, \
                patch.object(source.subprocess, "check_output") as listed:
            listed.return_value = ""
            result = source.exercise(None)
            self.assertNotIn("discard", str(result))
            self.assertFalse(result["report"]["complete"])
            self.assertEqual(run.call_args.kwargs["stderr"], sp.DEVNULL)
            self.assertEqual(listed.call_args.kwargs["stderr"], sp.DEVNULL)
            listed.side_effect = sp.CalledProcessError(1, "discard")
            with self.assertRaisesRegex(RuntimeError, "^cleanup$"):
                source.exercise(None)

    def test_each_control_must_be_present_and_typed(self):
        import source
        summary = dict(installed=True, discovery=True, issuer_verified=True,
                       denied_without_grant=True, subjects=2, visits=2, registration="registered",
                       authorized_histories=2, consent="authorized", consent_denied=True, link_ms=0,
                       baseline_ms=3, permission_ms=8, decision="denied", assertions=2, targets=2,
                       unaffected=True, rejected_bindings=36,
                       compared=dict.fromkeys(assess.CAPABILITIES[1:6], "constant"))
        self.assertTrue(source.result_summary(summary)["report"]["complete"])
        rejected = dict(summary, targets=0, compared={**summary["compared"], "provenance": "unavailable"})
        partial = source.result_summary(rejected)["report"]
        self.assertFalse(partial["complete"])
        self.assertEqual(partial["results"]["provenance"], ("unproven", "missing-control"))
        denied = dict(rejected, trial_refusals=6, control_refusals=6,
                      compared={**summary["compared"], "provenance": "patient-scope-denied"})
        partial = source.result_summary(denied)["report"]
        self.assertFalse(partial["complete"])
        self.assertEqual(partial["results"]["provenance"], ("unproven", "patient-scope-denied"))
        for change in (dict(targets=2), dict(rejected_bindings=35), dict(rejected_bindings=36.0),
                       dict(compared={**denied["compared"], "confirmation": "patient-scope-denied"})):
            with self.assertRaises(RuntimeError):
                source.result_summary({**denied, **change})
        for key in summary:
            incomplete = {k: v for k, v in summary.items() if k != key}
            with self.assertRaises(RuntimeError):
                source.result_summary(incomplete)
        for change in (dict(subject="discard"), dict(permission_ms=True), dict(permission_ms=600001),
                       dict(verified=True), dict(unaffected=1), dict(compared={}),
                       dict(compared={**summary["compared"], "provenance": "exact"}),
                       dict(assertions=2.0), dict(targets=1), dict(decision="timeout")):
            with self.assertRaises(RuntimeError):
                source.result_summary({**summary, **change})
