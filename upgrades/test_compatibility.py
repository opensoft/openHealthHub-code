"""Inert plan and independently approved release pair."""
from cases import (Pair, Plans, PRIOR, FINGERPRINT, OLD_MANIFEST, SOURCE, deepcopy,
                   patch, seal, module)


class Release(Pair):
    def test_actual_base(self):
        self.assertEqual((self.release.PRIOR, self.release.SIGNER, self.release.MANIFEST),
                         (PRIOR, FINGERPRINT, OLD_MANIFEST))
        self.assertEqual(self.release.OLD_BINARY,
                         "ed188e2bd7d5528f92915c392a7f06c93d708f8b03aacefa1bd78784136ee669")

    def test_independent_endorsement(self):
        data = self.archive()
        self.assertEqual(data, self.release.encode(SOURCE, dict(reversed(self.files.items()))))
        proof = self.proof | {"digest": seal.digest_of(data)}
        with patch.object(seal, "authentic", return_value=True) as verify:
            meta, files = self.release.verify(data, proof)
        verify.assert_called_once_with(bytes.fromhex(proof["signer"]),
                                       bytes.fromhex(proof["signature"]),
                                       seal.DOMAIN + bytes.fromhex(proof["digest"]))
        self.assertEqual(files, self.files)
        self.assertEqual(meta["version"], "0.13.0")
        self.assertEqual(meta["code"], SOURCE)
        self.assertEqual(meta["base"], PRIOR)
        self.assertEqual(meta["previous_manifest"], OLD_MANIFEST)
        self.assertEqual(meta["contracts"], seal.CONTRACTS)
        self.assertEqual(meta["inputs"], seal.INPUTS)
        self.assertEqual(meta["sha256"], {k: seal.digest_of(v) for k, v in self.files.items()})

    def test_authenticate_before_parsing(self):
        data = self.archive()
        proof = self.proof | {"digest": seal.digest_of(data)}
        for artifact, witness in ((data+b"x", proof), (data, self.proof), (data, proof),
                                  (data, proof | {"signer": "11"*44}),
                                  (data, proof | {"signature": ""})):
            with self.subTest(length=len(artifact)), patch.object(self.release, "inspect"):
                with self.assertRaises(seal.Refusal):
                    self.release.verify(artifact, witness)

    def test_stale_or_unknown_members(self):
        for change in ({"secret": b"hidden"}, {seal.BINARY: b"old"}, {"migration.py": b""}):
            with self.subTest(change=list(change)), self.assertRaises(seal.Refusal):
                self.release.encode(SOURCE, self.files | change)
        del self.files[seal.NOTICES]
        with self.assertRaises(seal.Refusal):
            self.archive()

    def test_changed_contents_or_order(self):
        data = self.archive()
        for altered in (data[:-1], data+b"x", data.replace(b"candidate", b"substitute"),
                        data.replace(b"0.13.0", b"0.13.1"), b""):
            with self.assertRaises(seal.Refusal):
                self.release.inspect(altered)

    def test_distinct_upgrade(self):
        with patch.object(self.release, "OLD_BINARY", seal.digest_of(self.files[seal.BINARY])):
            with self.assertRaises(seal.Refusal):
                self.archive()

    def test_inconsistent_build_rejected_before_endorsement(self):
        builder = module(self, "make_upgrade")
        with patch.object(builder, "build", side_effect=(self.archive(), b"wrong")), \
                patch.object(builder, "endorse") as sign:
            with self.assertRaises(seal.Refusal):
                builder.candidate(SOURCE)
            sign.assert_not_called()


class Planning(Plans):
    def test_plan_returns_full_path(self):
        before = deepcopy((self.identity, self.facts, self.evidence))
        result = self.plan()
        self.assertEqual(before, (self.identity, self.facts, self.evidence))
        self.assertEqual(result["migration"], "exchange_upgrade_v1")
        self.assertEqual(result["return"], ["compatible", "hold"])
        self.assertEqual(result["from"], self.facts)
        self.assertEqual(result["to"], self.p.inventory(self.identity, self.target, 2, True))
        self.assertEqual(result["baseline"], self.evidence)
        self.assertEqual(result["identity"], "88"*32)
        self.assertEqual(result["manifest"], seal.digest_of(seal.encode(self.identity)))
        self.assertEqual(result, self.plan())

    def test_incomplete_or_unverified_report(self):
        original = self.facts
        for name in ("service", "database", "administration", "participant", "adapters", "peers",
                     "contracts", "configuration", "generation", "target"):
            self.assertIn(name, original)
            for wrong in (None, False, "unapproved"):
                self.facts = deepcopy(original)
                self.facts[name] = wrong
                snapshot = deepcopy(self.facts)
                with self.subTest(category=name), self.assertRaises(seal.Refusal):
                    self.plan()
                self.assertEqual(snapshot, self.facts)

    def test_invalid_recovery_proof(self):
        original = self.evidence
        for key, bad in (("checkpoint", None), ("witness", "00"*32), ("expires", 500),
                         ("decisions", 64), ("decisions", True), ("paused", 1), ("jobs", 0),
                         ("owner", ""), ("revision", 22), ("generation", 0), ("clinical", "hidden")):
            self.evidence = original | {key: bad}
            with self.subTest(key=key), self.assertRaises(seal.Refusal) as refusal:
                self.plan()
            self.assertNotIn("hidden", str(refusal.exception))

    def test_unverified_candidate(self):
        for key in ("code", "version", "previous_manifest", "base", "contracts", "inputs", "schema"):
            before = self.identity
            self.identity = before | {key: "unknown"}
            with self.subTest(category=key), self.assertRaises(seal.Refusal):
                self.plan()
            self.identity = before

    def test_unused_and_ambiguous_values(self):
        self.facts["unexpected"] = True
        with self.assertRaises(seal.Refusal):
            self.plan()

    def test_signer_and_artifact_are_bound_to_the_transition(self):
        self.assertIn("approval", self.plan())
        alternate = self.proof | {"signer": self.proof["signer"][:24]+"22"*32}
        artifact = self.archive()
        self.proof["digest"] = alternate["digest"] = seal.digest_of(artifact)
        verifier = module(self, "trusted")
        plan = self.plan()
        with patch.object(seal, "authentic", return_value=True):
            verifier.authorized(artifact, self.proof, plan, plan["approval"])
            with self.assertRaises(seal.Refusal):
                verifier.authorized(artifact, alternate, plan, plan["approval"])
            different = self.proof | {"digest": "cd"*32}
            with self.assertRaises(seal.Refusal):
                verifier.authorized(artifact, different, plan, plan["approval"])

    def test_recovery_generation_cannot_use_earlier_keys(self):
        self.evidence["generation"] = 2
        self.facts["generation"] = 2
        with self.assertRaises(seal.Refusal):
            self.plan()
