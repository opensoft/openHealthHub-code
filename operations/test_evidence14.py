"""The detached report must prove exactly the independently rehearsed actions."""
from copy import deepcopy
from hashlib import sha256
import unittest

from samples import module
from telemetry import encode
from test_runbook import PATHS, SETUP


def checksum(data):
    return sha256(encode(data)).hexdigest()


RUN = "45"*32
RELEASE = {"source": "ab"*20, "guide": "89"*32, "launcher": "23"*32,
           "manifest": "34"*32, "digest": "ef"*32, "signer": "01"*32}


def observed(cause):
    count = 2 if cause == "receipt" else 1
    routes = ["disabled", "idle", "active", "idle"]
    if count == 2:
        routes.append("active")
    if cause != "storage":
        routes.append("paused")
    return {"run": RUN, "cause": cause, "diagnosis": cause,
            "steps": [*SETUP, *PATHS[cause], "dispose"], "routes": routes,
            "native": {"accepted": count, "receipts": count, "billing": 0, "batches": 0, "outbound": 0},
            "reviewed": 1, "disposal": "verified",
            "opened": ["service", "storage"] if cause == "service" else [cause],
            "age": 10, "missing": True, "generation": count}


def report():
    return {"identity": RELEASE.copy(), "run": RUN, "disposal": "verified",
            "groups": [[observed("service"), observed("receipt")],
                       [observed("authority"), observed("storage")]]}


class Detached(unittest.TestCase):
    def setUp(self):
        self.api = module(self, "evidence14")
        self.value = report()
        self.ref = checksum(self.value)

    def reject(self):
        witness = checksum(self.value)
        with self.assertRaises(ValueError):
            self.api.verify(self.value, RELEASE, witness)

    def test_independently_recorded_inventory(self):
        self.api.verify(self.value, RELEASE, self.ref)
        self.value["groups"].reverse()
        with self.assertRaises(ValueError):
            self.api.verify(self.value, RELEASE, self.ref)

    def test_foreign_or_changed_approval(self):
        for field in RELEASE:
            self.value = report()
            self.value["identity"][field] = "c"*len(RELEASE[field])
            self.reject()

    def test_substitution_and_wrong_fault(self):
        for key, value in (("run", "9"*64), ("cause", "storage"), ("diagnosis", "service"),
                           ("opened", []), ("age", 5), ("missing", False), ("generation", 1)):
            self.value = report()
            self.value["groups"][0][1][key] = value
            self.reject()

    def test_missing_or_altered_effect(self):
        for key in ("accepted", "receipts", "billing", "batches", "outbound"):
            for wrong in (True, -1, 3):
                self.value = report()
                self.value["groups"][0][0]["native"][key] = wrong
                self.reject()
        self.value = report()
        del self.value["groups"][0][0]["reviewed"]
        self.reject()

    def test_missing_or_duplicate_procedure(self):
        for case in report()["groups"][0]:
            for action in case["steps"]:
                self.value = report()
                self.value["groups"][0][int(case["cause"] == "receipt")]["steps"].remove(action)
                self.reject()
        self.value = report()
        self.value["groups"][1][0]["steps"].append("dispose")
        self.reject()

    def test_duplicate_or_foreign_evidence(self):
        self.value["groups"][1][1] = deepcopy(self.value["groups"][1][0])
        self.reject()
        self.value = report()
        self.value["groups"][0][1]["native"]["label"] = "synthetic-marker"
        self.reject()
        self.value = report()
        self.value["groups"].pop()
        self.reject()

    def test_incomplete_disposal(self):
        for level in (self.value, self.value["groups"][1][0]):
            level["disposal"] = "pending"
            self.reject()
            level["disposal"] = "verified"

    def test_rehearsal_captures_independent_records(self):
        import rehearsal14
        import inspect
        self.assertTrue(hasattr(rehearsal14, "outcome"))
        self.assertIn("outcome(", inspect.getsource(rehearsal14.scenario))
