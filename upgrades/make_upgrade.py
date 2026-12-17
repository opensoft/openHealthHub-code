"""Build twice from the reviewed commit before requesting one offline signature."""
import json

import build_release
import release_pair
import sandbox
import seal


def build(code):
    compiled = build_release.compile_once(code)
    seal.require(compiled.keys() == {seal.BINARY, seal.NOTICES}, "compiler")
    parts = {name: build_release.read(code, "upgrades/"+name)
             for name in release_pair.MEMBERS - compiled.keys()}
    return release_pair.encode(code, compiled | parts)


def endorse(code, digest):
    signer = build_release.read(code, "distribution/signing.py")
    return json.loads(sandbox.private_job("sign", signer, digest.encode()))


def candidate(code):
    first = build(code)
    seal.require(first == build(code), "reproducibility")
    release_pair.inspect(first)
    proof = endorse(code, seal.digest_of(first))
    release_pair.verify(first, proof)
    return first, proof
