"""Configuration regressions use fresh, unprivileged synthetic values."""
from copy import deepcopy
import json
import secrets
import unittest
from unittest.mock import patch
from uuid import uuid4

import seal
from test_release import HERE, require_module

ROLES = ("editor", "source", "destination", "approver", "operator", "worker", "auditor",
         "direct", "pause", "master")
IDS = ("tenant_id", "source_id", "destination_id", "link_id", "route_id")
LIMITS = {"seconds": 240, "decisions": 64, "destroy_hours": 24, "export_days": 30,
          "memory_mib": 768, "processes": 256}


def binding():
    return {**{k: str(uuid4()) for k in IDS}, **seal.CONTRACTS, "purpose": "billing",
            "profile": "openchart-billing-v1"}


def provision(target, approved, scope):
    refs = {role: role+"/"+str(uuid4()) for role in ROLES}
    plan = {"version": 1, "binding": scope, "target": target, "roles": refs,
            "limits": LIMITS.copy(), "database": "private-postgres-15", "listener": "private-pipe"}
    keys = {name: secrets.token_hex(32) for name in refs.values()}
    trust = {"target": target, "release": approved,
             "plan": seal.digest_of(seal.encode(plan)), "keys": keys}
    return plan, trust


class Plan(unittest.TestCase):
    def setUp(self):
        self.config = require_module(self, "configuration")
        self.target = secrets.token_hex(32)
        self.approved = secrets.token_hex(32)
        self.plan, self.trust = provision(self.target, self.approved, binding())

    def validate(self, raw, authority):
        with patch("subprocess.run", side_effect=AssertionError), \
                patch("socket.socket", side_effect=AssertionError), \
                patch("io.open", side_effect=AssertionError), \
                patch("builtins.open", side_effect=AssertionError):
            return self.config.resolve(raw, authority, self.target, self.approved)

    def reject(self, plan, trust):
        with self.assertRaisesRegex(seal.Refusal, r"^(configuration|identity|scope|reference)$"):
            self.validate(plan, trust)

    def reject_plan(self, plan):
        data = seal.encode(plan) if isinstance(plan, dict) else plan
        # A matching digest must never turn an unsafe value into a valid plan.
        self.reject(data, seal.encode(self.trust | {"plan": seal.digest_of(data)}))

    def test_initial_plan(self):
        selected = self.validate(seal.encode(self.plan), seal.encode(self.trust))
        self.assertEqual(selected.boot["binding"], self.plan["binding"])
        self.assertEqual(set(selected.boot["principals"]), set(ROLES) - {"master"})
        self.assertEqual(set(selected.boot), {"binding", "principals", "secret"})
        self.assertEqual(selected.report(), {"version": seal.VERSION, "schema": 1,
                                             "state": "planned", "purpose": "billing",
                                             "release": self.approved, "plan": self.trust["plan"]})
        for value in [self.target, *self.trust["keys"].values()]:
            self.assertNotIn(value, repr(selected))
        self.assertNotIn(str(selected.boot["secret"]), repr(selected))

    def test_fields_exact_at_every_depth(self):
        for field in (None, "limits", "binding", "roles"):
            keys = self.plan[field] if field else self.plan
            for key in [*keys, "unexpected"]:
                plan = deepcopy(self.plan)
                group = plan[field] if field else plan
                if key in group:
                    del group[key]
                else:
                    group[key] = True
                with self.subTest(field=field, key=key):
                    self.reject_plan(plan)

    def test_wrong_types_and_bounds(self):
        for key, expected in LIMITS.items():
            for value in (None, expected-1, expected+1, float(expected), True, [], str(expected)):
                self.reject_plan(self.plan | {"limits": LIMITS | {key: value}})
        for version in (True, 1.0, "1", 0, 2, None):
            self.reject_plan(self.plan | {"version": version})

    def test_repeated_or_ambiguous_values(self):
        data = seal.encode(self.plan)
        for key in ("tenant_id", "seconds", "version", "source"):
            field = seal.encode(key) + b":"
            self.reject_plan(data.replace(field, field+b"null,"+field))
        for malformed in (b"", b"null", b"[]", b"\xff", b"NaN", b"["*2000, data+b"{}",
                          data+b" "*16384, b'{"url":"private input"}'):
            self.reject_plan(malformed)

    def test_private_target_and_no_privilege_fields(self):
        for key, value in (("database", "shared"), ("listener", "0.0.0.0"), ("listener", "::"),
                           ("target", "https://invalid.invalid"), ("callback", "127.0.0.1"),
                           ("grant", True), ("activate", True), ("pause", False), ("clock", 1),
                           ("revision", 2), ("credential", "secret"), ("path", "/tmp")):
            self.reject_plan(self.plan | {key: value})

    def test_binding(self):
        scope = self.plan["binding"]
        for key in IDS:
            for value in ("", "ABCDEFAB-ABCD-4CEF-8BCD-000000000000", "0"*32, [], "not-an-id", str(uuid4()).replace("-", "")):
                self.reject_plan(self.plan | {"binding": scope | {key: value}})
            other = IDS[(IDS.index(key)+1) % len(IDS)]
            self.reject_plan(self.plan | {"binding": scope | {key: scope[other]}})
        for key in ("profile", "purpose", *seal.CONTRACTS):
            self.reject_plan(self.plan | {"binding": scope | {key: "unapproved"}})

    def test_role_references(self):
        refs = self.plan["roles"]
        for value in (refs["source"], "../credential", "editor/unknown", None, secrets.token_hex(32)):
            self.reject_plan(self.plan | {"roles": refs | {"editor": value}})
        plan = deepcopy(self.plan)
        plan["roles"]["source"], plan["roles"]["editor"] = refs["editor"], refs["source"]
        self.reject_plan(plan)

    def test_unresolved_or_shared(self):
        raw = seal.encode(self.plan)
        refs = self.plan["roles"]
        keys = self.trust["keys"]
        for name in keys:
            reduced = keys.copy()
            del reduced[name]
            self.reject(raw, seal.encode(self.trust | {"keys": reduced}))
        for value in ("", [], None, "00"*32, "zz"*32, keys[refs["operator"]]):
            changed = keys | {refs["master"]: value}
            self.reject(raw, seal.encode(self.trust | {"keys": changed}))
        extra = keys | {"other": secrets.token_hex(32)}
        self.reject(raw, seal.encode(self.trust | {"keys": extra}))

    def test_untrusted_authority(self):
        data = seal.encode(self.plan)
        for key in ("release", "target", "plan", "extra"):
            self.reject(data, seal.encode(self.trust | {key: secrets.token_hex(32)}))
        blob = seal.encode(self.trust)
        self.reject(data, blob.replace(b'"keys":', b'"keys":{},"keys":'))
        self.reject(data, b"[]")
        self.reject(data, blob+b" "*16384)
        self.reject(data, seal.encode(provision(self.target, self.approved, binding())[1]))

    def test_invalid_role_even_with_matching_store(self):
        plan = deepcopy(self.plan)
        keys = self.trust["keys"].copy()
        reference = plan["roles"]["editor"]
        plan["roles"]["editor"] = "operator/"+str(uuid4())
        keys[plan["roles"]["editor"]] = keys.pop(reference)
        data = seal.encode(plan)
        store = self.trust | {"keys": keys, "plan": seal.digest_of(data)}
        self.reject(data, seal.encode(store))

    def test_target_attestation_required(self):
        for target in ("", "localhost", "0"*64, "https://invalid.invalid"):
            self.target = target
            plan, store = provision(target, self.approved, binding())
            self.reject(seal.encode(plan), seal.encode(store))

    def test_schema_and_inert_example(self):
        schema = json.loads((HERE/"schema.json").read_bytes())
        example = (HERE/"example.json").read_bytes()
        self.assertEqual(set(json.loads(example)), set(self.plan))
        self.assertFalse(schema["additionalProperties"])
        self.assertEqual(set(schema["required"]), set(self.plan))
        for key in ("limits", "roles", "binding"):
            section = schema["properties"][key]
            self.assertEqual(set(section["required"]), set(self.plan[key]))
            self.assertFalse(section["additionalProperties"])
        for key, value in LIMITS.items():
            self.assertEqual(schema["properties"]["limits"]["properties"][key]["const"], value)
        self.reject_plan(example)
