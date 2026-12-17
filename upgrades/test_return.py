"""Compare current control evidence before any attempt at reversal."""
import os
from types import SimpleNamespace

from cases import Plans, module, seal, patch


class Return(Plans):
    def setUp(self):
        super().setUp()
        self.undo = module(self, "rollback")
        self.evidence["jobs"] = 1
        self.bound = self.plan()
        self.boot = {"principals": {name: list(os.urandom(32)) for name in
                                    ("operator", "source", "destination", "pause")}}
        self.row = {"receipts": 1, "jobs": 1, "consumed": 1, "uncertain": 0, "held": 0, "queued": 0,
                    "attempts": [1], "generation": 1, "revision": 23, "decisions": 23, "revoked": False,
                    "migrated": True, "expires": 239000, "checkpoint": "55"*32}
        self.proof = {"source": "ab"*32, "practice": "ab"*32, "requests": 1, "receipts": 1, "issued": 101,
                      "recovery": 1, "configuration": 1, "generation": 2, "health": "failed",
                      "target": self.target, "transition": self.bound["identity"],
                      "plan": seal.digest_of(seal.encode(self.bound)), "action": "compatible"}

        workload = {"reads": "31"*32, "messages": "32"*32}
        self.row.update(workload)
        self.proof.update(workload)

    def decide(self, action, **change):
        packet = self.proof | change
        packet.update(plan=seal.digest_of(seal.encode(self.bound)), action=action)
        votes = self.undo.attest(packet, self.boot)
        return self.undo.choose(self.bound, self.row, packet, votes, self.boot, 500, action)

    def test_confirmed_compatible_return(self):
        self.assertEqual(self.decide("compatible"), "compatible")

    def late_commit(self):
        self.evidence.update(paths=["coordinated", "hold"], jobs=2)
        self.bound = self.p.plan(self.identity, self.facts, self.target, self.evidence, "88"*32,
                                 500, self.bound["approval"])
        self.row.update(jobs=2, attempts=[1, 1], uncertain=1)
        self.proof["receipts"] = 2

    def test_late_commit_requires_coordinated_recovery(self):
        self.late_commit()
        with self.assertRaises(seal.Refusal):
            self.decide("compatible", receipts=2)
        self.assertEqual(self.decide("coordinated", receipts=2), "coordinated")

    def test_unreadable_schema(self):
        for change in ({"recovery": 2}, {"configuration": 2}):
            with self.assertRaises(seal.Refusal):
                self.decide("compatible", **change)


    def test_unsafe_proof(self):
        self.assertEqual(self.decide("compatible"), "compatible")
        for name, value in (("source", None), ("practice", "ef"*32), ("requests", 0),
                            ("generation", 1), ("issued", -9000), ("issued", 501),
                            ("issued", True), ("target", "00"*32), ("receipts", 5),
                            ("configuration", None), ("health", "unknown"),
                            ("transition", "11"*32), ("diagnostic", "private")):
            with self.subTest(key=name), self.assertRaises(seal.Refusal) as refusal:
                self.decide("compatible", **{name: value})
            self.assertNotIn("private", str(refusal.exception))

    def test_unknown_authority_is_not_a_vote(self):
        signatures = self.undo.attest(self.proof, self.boot)
        for role in ("operator", "source", "destination", "pause"):
            with self.subTest(role=role), self.assertRaises(seal.Refusal):
                self.undo.choose(self.bound, self.row, self.proof, signatures | {role: "00"*32},
                                 self.boot, 500, "compatible")

    def test_signed_workload_substitution_is_denied(self):
        for field in ("messages", "reads"):
            self.assertIn(field, self.proof)
            with self.assertRaises(seal.Refusal):
                self.decide("compatible", **{field: "ea"*32})

    def test_no_expired_return(self):
        self.bound["baseline"]["expires"] = 500
        with self.assertRaises(seal.Refusal):
            self.decide("compatible")

    def test_unresolved_or_revoked_stays_fenced(self):
        original = self.row
        for key, value in (("uncertain", 1), ("queued", 1), ("revoked", True),
                           ("held", 1), ("decisions", 63)):
            self.row = original | {key: value}
            with self.subTest(key=key), self.assertRaises(seal.Refusal):
                self.decide("compatible")

    def test_no_restore_before_proof(self):
        feed = SimpleNamespace(start=lambda: None)
        with patch.object(self.undo, "restore") as command:
            with self.assertRaises(seal.Refusal):
                self.undo.reverse(feed, {}, {}, {}, "coordinated")
            command.assert_not_called()

    def test_generation_after_restore(self):
        next_row = self.row | {"decisions": 24, "revision": 24, "generation": 2}
        self.undo.retained(self.row, next_row)
        for key in self.row:
            with self.subTest(field=key), self.assertRaises(seal.Refusal):
                self.undo.retained(self.row, next_row | {key: None})

    def test_cannot_reuse_an_approval_for_another_manifest_or_return(self):
        packet = self.proof.copy()
        votes = self.undo.attest(packet, self.boot)
        for change in ({"manifest": "ab"*32}, {"baseline": self.bound["baseline"] | {"owner": "ef"*32}}):
            with self.subTest(change=next(iter(change))), self.assertRaises(seal.Refusal):
                self.undo.choose(self.bound | change, self.row, packet, votes, self.boot, 500, "compatible")

    def test_unproven_schema_never_requests_restore(self):
        self.late_commit()
        self.assertEqual(self.decide("coordinated"), "coordinated")
        for version in ({"recovery": 2}, {"configuration": 2}):
            with self.assertRaises(seal.Refusal):
                self.decide("coordinated", **version)

    def test_restore_requires_fresh_operator_and_current_votes(self):
        import hmac
        import io
        self.assertTrue(hasattr(self.undo, "authorize_restore"))
        self.assertTrue(hasattr(self.undo, "timed_frame"))
        ready = {"generation": 1, "revision": 23, "challenge": "nonce"}
        body = seal.encode(ready | {"command": {"op": "restore"}})
        def tag(name, message):
            return hmac.digest(bytes(self.boot["principals"][name]), message, "sha256").hex()
        approval = self.proof | {"action": "coordinated"}
        votes = self.undo.attest(approval, self.boot)
        gate = SimpleNamespace(packet=approval, votes=votes, plan=self.bound, boot=self.boot)
        frame = {"payload": body.decode(), "signature": tag("operator", body),
                 "current": [tag(name, b"current/"+body) for name in ("source", "destination", "pause")]}
        raw = seal.encode(frame)+b"\n"
        self.undo.authorize_restore(raw, ready, gate, 500)
        with self.assertRaises(seal.Refusal):
            self.undo.authorize_restore(raw, ready, gate, 5101)
        for mutation in ({"current": [""]*3}, {"signature": "00"*32}):
            data = seal.encode(frame | mutation)+b"\n"
            with self.assertRaises(seal.Refusal):
                self.undo.authorize_restore(data, ready, gate, 500)
        read, write = os.pipe()
        with io.open(read, "rb") as stream, io.open(write, "wb", buffering=0) as writer:
            writer.write(b"{")
            deadline = self.undo.coordinator.now()+25
            with self.assertRaises(seal.Refusal):
                self.undo.timed_frame(stream, deadline)
