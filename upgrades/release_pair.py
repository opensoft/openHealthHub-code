"""Trusted verifier for the one admitted base and a signed upgrade delta."""
import json
from pathlib import Path
import re
import stat

import seal
from seal import require

PRIOR = "2f0f6ec5669c0fd7fceace1d08de7a689c75f551ef32d69906d61f99eb9394de"
SIGNER = "d10e437f0360f1ef94f6eed0da2d05ef77616977af1635b32145a4ae5d45b115"
MANIFEST = "7a8427cc5ab1cae63e5f101c7887bb0a24905788018f615443efb5af9f6fa3c8"
OLD_BINARY = "ed188e2bd7d5528f92915c392a7f06c93d708f8b03aacefa1bd78784136ee669"
SOURCE = "e484df1a202ad7ab2b8f1acee78af8686518f116"
VERSION = "0.13.0"
UPGRADE = "upgrade"
SCHEMA = {"plan": 1, "recovery": 1, "administration": "0.1.0", UPGRADE: 1}
MEMBERS = frozenset({seal.BINARY, seal.NOTICES, "operator.md", "coordinator.py",
                     "migration.py", "compatibility.py", "progress.py", "rollback.py", "session.py"})
BAD = "artifact"
DIGEST = "digest"
IDENTITY = "release"


def prior_file(root, name, limit):
    path = root / name
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and
            info.st_mode & 0o077 == 0 and 0 < info.st_size <= limit, BAD)
    return path.read_bytes()


def original(data, proof):
    require(proof[DIGEST] == PRIOR and
            seal.digest_of(seal.material(proof["signer"], 44, IDENTITY)) == SIGNER, IDENTITY)
    meta, files = seal.verify(data, **proof)
    require(seal.digest_of(seal.encode(meta)) == MANIFEST and meta["code"] == SOURCE and
            meta["sha256"][seal.BINARY] == OLD_BINARY, IDENTITY)
    return meta, files


def prior(root):
    approved = Path(__file__).resolve().parents[2]/".git/offline/openhealthhub/0.12.0"/SOURCE
    require(Path(root).absolute() == approved, BAD)
    root = approved
    try:
        require(root.resolve() == root.absolute() and root.stat().st_mode & 0o077 == 0, BAD)
        data = prior_file(root, "openhealthhub-0.12.0.tar", seal.LIMIT)
        proof = {DIGEST: PRIOR, "signer": prior_file(root, "signer.der", 44).hex(),
                 "signature": prior_file(root, "signature", 128).decode("ascii")}
        _, files = original(data, proof)
        return data, proof, files["seal.py"]
    except (OSError, UnicodeError) as exc:
        raise seal.Refusal(BAD) from exc


def manifest(code, hashes):
    require(isinstance(code, str) and re.fullmatch("[a-f0-9]{40}", code) and
            code != SOURCE and code != "0"*40, IDENTITY)
    require(isinstance(hashes, dict) and hashes.keys() == MEMBERS, BAD)
    for digest in hashes.values():
        require(any(seal.material(digest, 32, BAD)), BAD)
    require(hashes[seal.BINARY] != OLD_BINARY, IDENTITY)
    return {"version": VERSION, "code": code, "base": PRIOR, "previous_manifest": MANIFEST,
            "schema": SCHEMA, "platform": seal.RUNTIME, "builder": seal.BUILDER, "lock": seal.LOCK,
            "contracts": seal.CONTRACTS, "inputs": seal.INPUTS, "sha256": hashes}


def validate(meta):
    require(isinstance(meta, dict) and
            seal.encode(meta) == seal.encode(manifest(meta.get("code"), meta.get("sha256"))),
            IDENTITY)


def encode(code, files):
    require(files.keys() == MEMBERS and all(files.values()), BAD)
    require(files[seal.BINARY].startswith(b"\x7fELF\x02\x01"), BAD)
    meta = manifest(code, {k: seal.digest_of(v) for k, v in files.items()})
    return seal.archive(files | {seal.MANIFEST: seal.encode(meta)})


def inspect(data):
    # Accept only this canonical USTAR layout. Never extract an incoming path.
    require(0 < len(data) <= seal.LIMIT, BAD)
    files = {}
    offset = 0
    for name in sorted(MEMBERS | {seal.MANIFEST}):
        raw = data[offset+124:offset+135]
        require(re.fullmatch(rb"[0-7]{11}", raw), BAD)
        size = int(raw, 8)
        end = offset+512+size
        require(end <= len(data) and data[offset:offset+512] == seal.header(name, size), BAD)
        files[name] = data[offset+512:end]
        offset = end+(-size % 512)
    try:
        meta = json.loads(files.pop(seal.MANIFEST))
    except (ValueError, RecursionError) as exc:
        raise seal.Refusal(BAD) from exc
    require(isinstance(meta, dict) and data == encode(meta.get("code"), files), BAD)
    return meta, files


def approval(proof):
    signer = seal.material(proof["signer"], 44, IDENTITY)
    return {"digest": proof[DIGEST], "signer": seal.digest_of(signer)}


def validate_approval(expected):
    require(isinstance(expected, dict) and expected.keys() == {DIGEST, "signer"}, IDENTITY)
    for value in expected.values():
        require(any(seal.material(value, 32, IDENTITY)), IDENTITY)
    require(expected["digest"] != PRIOR and expected["signer"] != SIGNER, IDENTITY)


def verify(data, proof):
    require(isinstance(proof, dict) and proof.keys() == {DIGEST, "signature", "signer"}, BAD)
    require(0 < len(data) <= seal.LIMIT and seal.digest_of(data) == proof[DIGEST], DIGEST)
    public = seal.material(proof["signer"], 44, IDENTITY)
    signature = seal.material(proof["signature"], 64, IDENTITY)
    require(public.startswith(bytes.fromhex("302a300506032b6570032100")) and
            seal.digest_of(public) != SIGNER, IDENTITY)
    require(seal.authentic(public, signature, seal.DOMAIN + bytes.fromhex(proof[DIGEST])), IDENTITY)
    return inspect(data)
