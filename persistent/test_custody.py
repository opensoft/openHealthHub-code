"""PD2. Each privileged check requires fresh proof and two current readers."""
from copy import deepcopy
import unittest

from synthetic import Rig, fresh, keys, module


class Duties(unittest.TestCase):
    def setUp(self):
        module(self, "custody")
        self.signers = keys(self)
        self.rig = Rig(self, self.signers, fresh())
        self.api = self.rig.authority
        self.context = fresh()

    def check(self, action, signer="worker", proof=None):
        return self.api.require(action, self.context, proof or self.signers[signer].sign)

    def denied(self, action="deliver", signer="worker", proof=None):
        with self.assertRaisesRegex(ValueError, "^authority$"):
            self.check(action, signer, proof)

    def test_only_separate_roles(self):
        for action, role in (("install", "installer"), ("pause", "operator"),
                             ("publish", "approver"), ("resume", "approver"),
                             ("edit", "editor"), ("source-grant", "source"),
                             ("destination-grant", "destination"), ("deliver", "worker"),
                             ("observe", "observer"), ("fence", "fence")):
            with self.subTest(action=action):
                self.assertIsNone(self.check(action, role))
        for action, role in (("publish", "editor"), ("resume", "operator"),
                             ("source-grant", "destination"), ("destination-grant", "editor"),
                             ("deliver", "observer"), ("pause", "observer"),
                             ("install", "vault"), ("publish", "release"),
                             ("fence", "worker"), ("issue", "issuer")):
            self.denied(action, role)

    def test_rotation_revokes_without_extending_lifetime(self):
        self.check("deliver")
        self.rig.change("worker", key=self.signers["replacement"].public.hex(), generation=2)
        self.denied()
        self.check("deliver", "replacement")
        self.denied("publish", "replacement")
        self.rig.now = 300
        self.denied("deliver", "replacement")

    def test_rollback_and_reusing_superseded_key(self):
        original = deepcopy(self.rig.roster["worker"])
        self.check("deliver")
        self.rig.change("worker", key=self.signers["replacement"].public.hex(), generation=2)
        self.check("deliver", "replacement")
        self.rig.roster["worker"] = deepcopy(original)
        self.rig.vault.roster["worker"] = deepcopy(original)
        self.denied()
        self.rig.change("worker", generation=3)
        self.denied()

    def test_no_key_or_actor_aliasing(self):
        for role in ("issuer", "vault", "release", "operator"):
            self.rig.change("editor", key=self.signers[role].public.hex())
            self.denied("edit", role)
        self.rig.change("editor", key=self.signers["editor"].public.hex(),
                        subject=self.rig.roster["approver"]["subject"])
        self.denied("edit", "editor")

    def test_credential_boundaries_and_regressing_time(self):
        self.rig.now = 99
        self.denied()
        self.rig.now = 100
        self.check("deliver")
        self.rig.now = 299
        self.check("deliver")
        self.rig.now = 298
        self.denied()
        self.rig.now = 300
        self.denied()

    def test_conflicting_or_foreign_trust(self):
        self.check("deliver")
        self.rig.vault.roster["worker"]["generation"] = 2
        self.denied()
        self.rig.vault.roster["worker"]["generation"] = 1
        self.rig.issuer.signer = self.signers["replacement"]
        self.denied()

    def test_outage_has_no_cached_grace(self):
        self.check("deliver")
        def unavailable(*args):
            raise OSError("private-marker")
        self.rig.vault.signer.sign = unavailable
        self.denied()

    def test_operation_and_effect_are_independently_checked(self):
        self.check("deliver")
        self.rig.change("worker", revoked=True)
        self.denied()
        self.rig.change("worker", revoked=False)
        self.denied()
        self.check("fence", "fence")

    def test_revoked_during_challenge(self):
        def revoke(challenge):
            self.rig.change("worker", revoked=True)
            return self.signers["worker"].sign(challenge)
        self.denied(proof=revoke)

    def test_request_and_reader_replay(self):
        proofs = []
        def remember(challenge):
            proof = self.signers["worker"].sign(challenge)
            proofs.append(proof)
            return proof
        self.check("deliver", proof=remember)
        self.denied(proof=lambda _: proofs[0])
        stale = self.rig.issuer(fresh())
        self.rig.issuer = lambda _: stale
        self.rig.make()
        self.api = self.rig.authority
        self.denied()

    def test_closed_fields_and_no_implicit_renewal(self):
        original = deepcopy(self.rig.roster["worker"])
        self.check("deliver")
        for field, value in (("audience", "other"), ("scope", fresh()),
                             ("purpose", "other"), ("role", "source"), ("extra", "x"),
                             ("generation", True), ("expires", 301), ("revoked", 0),
                             ("key", "00"*44), ("subject", fresh())):
            self.rig.roster["worker"] = deepcopy(original)
            self.rig.vault.roster["worker"] = deepcopy(original)
            self.rig.change("worker", **{field: value})
            self.denied()

    def test_rotation_cannot_reassign_or_extend(self):
        self.check("deliver")
        replacement = self.signers["replacement"].public.hex()
        self.rig.change("worker", generation=2, key=replacement, expires=400)
        self.denied("deliver", "replacement")
        self.rig.change("worker", expires=300, subject=fresh())
        self.denied("deliver", "replacement")
