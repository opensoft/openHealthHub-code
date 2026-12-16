"""The pinned substrate and private process channel are the only supported profile."""
from copy import deepcopy
import inspect
import json
import unittest

import seal
from test_release import HERE, require_module, SOURCE


class Prerequisites(unittest.TestCase):
    def setUp(self):
        self.service = require_module(self, "service")
        self.manifest = seal.manifest(SOURCE, {name: b"member" for name in seal.FILES})

    def test_missing_and_wrong_platform(self):
        required = self.service.DEPENDENCIES
        for name in ("postgres", "psql", "pg_ctl", "initdb", "openssl", "python3",
                     "libseccomp", "packages"):
            self.assertRegex(required[name], r"^[a-f0-9]{64}$")
            reduced = required.copy()
            del reduced[name]
            for changed in (reduced, required | {name: "0"*64}):
                with self.assertRaisesRegex(seal.Refusal, "prerequisite"):
                    self.service.verify_inventory(changed, self.manifest["inputs"])

    def test_separate_peers_and_licenses(self):
        inputs = self.manifest["inputs"]
        self.service.verify_inventory(self.service.DEPENDENCIES.copy(), inputs)
        for key in inputs:
            for value in ("", False, None, "unsupported"):
                with self.subTest(field=key), self.assertRaisesRegex(seal.Refusal, "prerequisite"):
                    self.service.verify_inventory(self.service.DEPENDENCIES, inputs | {key: value})
            subset = deepcopy(inputs)
            del subset[key]
            with self.assertRaisesRegex(seal.Refusal, "prerequisite"):
                self.service.verify_inventory(self.service.DEPENDENCIES, subset)

    def test_supervision(self):
        expected = {"mode": "private-pipe", "start": ["bin/recovery", "open"],
                    "initialize": ["bin/recovery", "init"], "restart": "explicit",
                    "watchdog": 600, "database": "private-postgres-15"}
        self.assertEqual(json.loads((HERE/"supervision.json").read_bytes()), expected)
        self.assertEqual(self.service.POLICY, expected)

    def test_postmaster_is_a_waited_child(self):
        routine = inspect.getsource(self.service.database)
        self.assertIn("subprocess.Popen(", routine)
        self.assertIn(".wait(", routine)
        self.assertNotIn('"pg_ctl"', routine)

    def test_disabled_initialization(self):
        init = {"result": "ready", "revision": 0, "path": "paused", "generation": 1,
                "jobs": 0, "receipts": 0, "decisions": 0, "retired": False}
        self.service.disabled(init)
        for key in init:
            with self.subTest(field=key), self.assertRaises(seal.Refusal):
                self.service.disabled(init | {key: "unexpected"})

    def test_supervisor_requires_closed_bootstrap(self):
        self.assertTrue(callable(getattr(seal, "operate", None)))
        module = require_module(self, "install")
        self.assertTrue(callable(getattr(module, "operate", None)))


class Channel(unittest.TestCase):
    def test_fresh_challenge_and_three_independent_votes(self):
        module = require_module(self, "adapters") and require_module(self, "adapters.channel")
        calls = []
        row = {"generation": 3, "revision": 25, "challenge": "1234"*8, "path": "hub"}

        def sign(actor, data):
            calls.append((actor, data))
            return "ab"*32

        request = module.envelope(row, {"op": "publish"}, "approver", sign)
        payload = json.loads(request["payload"])
        self.assertEqual(payload, {k: row[k] for k in ("generation", "revision", "challenge")}
                         | {"command": {"op": "publish"}})
        self.assertEqual(set(request), {"payload", "current", "signature"})
        self.assertEqual([actor for actor, _ in calls], ["approver", "source", "destination", "pause"])
        self.assertEqual(calls[0][1], seal.encode(payload))
        self.assertEqual([data for _, data in calls[1:]], [b"current/"+seal.encode(payload)]*3)

    def test_no_invented_votes(self):
        module = require_module(self, "adapters") and require_module(self, "adapters.channel")
        row = {"generation": 1, "revision": 1, "challenge": "cd"*16}
        result = module.envelope(row, {"op": "grant"}, "source", lambda who, _: "")
        self.assertEqual(result["current"], ["", "", ""])
        self.assertEqual(result["signature"], "")
