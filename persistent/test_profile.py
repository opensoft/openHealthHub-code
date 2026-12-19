"""PD1. A separate authenticated control profile must start inert."""
from copy import deepcopy
import json
import unittest

from synthetic import PROFILE, ROOT, Rig, canonical, digest, keys, module, target

DOMAIN = b"openHealthHub/persistent/profile/v1\0"


class Intake(unittest.TestCase):
    def setUp(self):
        self.api = module(self, "profile")
        self.signers = keys(self)
        self.release = self.signers["release"]
        self.observation = target()
        self.calls = []
        self.members = {name: (ROOT / path).read_bytes() for name, path in {
            "Cargo.lock": "durable-delivery/Cargo.lock",
            "upstreams.lock.json": "../spec/contracts/upstreams.lock.json",
            "openchart-mapping.json": "../spec/contracts/v1/openchart-mapping.json",
            "profile.py": "persistent/profile.py", "custody.py": "persistent/custody.py",
            "operator.md": "persistent/operator.md", "seal.py": "distribution/seal.py",
        }.items()}
        self.raw = self.api.inventory("2a"*20, self.members)
        self.approve(self.raw)

    def approve(self, raw):
        self.approval = self.api.Approval(self.release.public, digest(raw),
                                          digest(self.members["operator.md"]))
        self.sig = self.release.sign(DOMAIN + raw)
        self.rig = Rig(self, self.signers, digest(raw))

    def start(self, **change):
        def installer(challenge):
            self.calls.append(challenge)
            return self.signers["installer"].sign(challenge)
        args = {"manifest": self.raw, "signature": self.sig, "members": self.members,
                    "approval": self.approval, "observe": lambda: self.observation,
                    "authority": self.rig.authority, "installer": installer}
        return self.api.start(**(args | change))

    def refuse(self, **change):
        before = deepcopy(self.observation)
        with self.assertRaisesRegex(ValueError, "^(profile|target|authority)$"):
            self.start(**change)
        self.assertEqual(before, self.observation)
        self.assertFalse(self.calls)

    def test_real_signature_disabled_and_reproducible(self):
        result = self.start()
        self.assertEqual(self.raw, self.api.inventory("2a"*20, dict(reversed(self.members.items()))))
        self.assertEqual(result.report(), {"profile": PROFILE, "state": "disabled",
                                          "admissions": 0, "digest": digest(self.raw)})
        self.assertEqual(len(self.calls), 1)
        self.assertIn(b'"action":"install"', self.calls[0])
        self.assertIn(digest(self.raw).encode(), self.calls[0])
        self.assertNotIn(self.observation["services"]["chart"]["identity"], repr(result))

    def test_altered_and_missing_members(self):
        for name in self.members:
            with self.subTest(name=name):
                self.refuse(members=self.members | {name: self.members[name]+b" "})
                self.refuse(members={k: v for k, v in self.members.items() if k != name})
        self.refuse(members=self.members | {"credential": b"private-marker"})

    def test_even_signed_policy_and_contract_substitution_fails(self):
        for key, value in (("profile", "0.14.0"), ("platform", "linux/arm64"),
                           ("network", "qa"), ("callback", "private-marker"),
                           ("limits", {"seconds": 241}), ("source", "0"*40)):
            raw = canonical(json.loads(self.raw) | {key: value})
            self.approve(raw)
            self.refuse(manifest=raw)
        for member in ("Cargo.lock", "openchart-mapping.json", "upstreams.lock.json"):
            with self.assertRaisesRegex(ValueError, "^profile$"):
                self.api.inventory("2a"*20, self.members | {member: b"substitute"})

    def test_noncanonical_duplicate_and_overlong(self):
        for raw in (self.raw+b"\n", b'{"profile":"other",'+self.raw[1:],
                    b"{"*600, b" "*65537, b"\xff"):
            self.approve(raw)
            self.refuse(manifest=raw)

    def test_independent_signer_digest_guide_and_domain(self):
        other = self.signers["replacement"]
        self.refuse(signature=other.sign(DOMAIN+self.raw))
        self.refuse(signature=self.release.sign(b"openHealthHub/offline/v1\0"+self.raw))
        self.refuse(signature=self.sig[:-1])
        self.refuse(approval=self.api.Approval(other.public, digest(self.raw),
                                              digest(self.members["operator.md"])))
        self.refuse(approval=self.api.Approval(self.release.public, "2e"*32,
                                              digest(self.members["operator.md"])))
        self.refuse(approval=self.api.Approval(self.release.public, digest(self.raw), "34"*32))

    def test_previous_profile_refuses_new_inventory(self):
        from operations import intake
        with self.assertRaises(ValueError):
            intake.describe("2a"*20, self.members)
        self.refuse(approval={"signer": digest(self.release.public), "digest": digest(self.raw)})

    def test_live_shared_and_unmeasured_targets(self):
        for field, value in (("network", "public"), ("origin", "qa"),
                             ("published", 0), ("published", True), ("host_mounts", True),
                             ("watchdog", False), ("postgres", 15.0), ("storage", "shared"),
                             ("platform", "linux/arm64"), ("credential", "private-marker")):
            with self.subTest(field=field):
                self.refuse(observe=lambda: self.observation | {field: value})
        self.refuse(observe=lambda: None)

    def test_disjoint_control_and_independent_witness(self):
        for key in ("trust", "store", "namespace", "identity"):
            for first, second in (("chart", "direct-chart"), ("practice", "direct-practice"),
                                  ("witness", "hub"), ("vault", "issuer"), ("observer", "pause")):
                snapshot = deepcopy(self.observation)
                roles = snapshot["services"]
                roles[first][key] = roles[second][key]
                self.refuse(observe=lambda: snapshot)
        del self.observation["services"]["direct-chart"]
        self.refuse()

    def test_no_result_on_lost_or_absent_installer(self):
        def unavailable(*args):
            raise OSError("private-marker")
        self.refuse(observe=unavailable)
        self.refuse(installer=unavailable)
        self.refuse(installer=lambda *_: False)
        self.refuse(authority=None)

    def test_changed_target_during_verification(self):
        rows = iter([self.observation, target()])
        def observe():
            return next(rows)
        with self.assertRaisesRegex(ValueError, "^target$"):
            self.start(observe=observe)

    def test_guide_swap_while_installer_is_signing(self):
        def substitute(request):
            self.members["operator.md"] = b"unapproved instructions"
            return self.signers["installer"].sign(request)
        self.refuse(installer=substitute)
