"""One-way synthetic pair provisioning outside both applications."""
from base64 import b64encode
from hashlib import sha256
import json
from pathlib import Path
import secrets
import subprocess
import sys
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def fingerprint(value):
    return sha256(encode(value)).hexdigest()


def provision():
    roles = ("chart", "practice")
    signing = {role: Ed25519PrivateKey.generate() for role in roles}
    names = {role: role+"-"+uuid4().hex+".localhost" for role in roles}
    identities = {role: str(uuid4()) for role in (*roles, "tenant")}
    cfg = dict(identities, transport_key=secrets.token_hex(32), link_key=secrets.token_hex(32),
               approvers={r: b64encode(k.public_key().public_bytes_raw()).decode()
                          for r, k in signing.items()})
    contract = "openpractice-ehr-clinical-facts"
    pins = {"1.0": "9ae9648bd803f3bae6ee04fc0123409b741b8466a9a013f19d4dd91def07900d",
            "2.0": "716d24015cb1a25455241f54681435ee1b79bad0bc028c3438e1710b4317da73"}
    pair = fingerprint([cfg[r] for r in ("tenant", *roles)] + [contract, pins])
    proofs = []
    previous = None
    for seq, phase in enumerate(("legacy", "frozen", "drain", "retired"), 1):
        record = {"pair": pair, "contract": contract, "pins": pins, "phase": phase, "sequence": seq,
                      "previous": previous, "legacy_reconciled": True, "entries": {}, "closed": {}}
        signatures = {r: b64encode(k.sign(b"ehr-admission-v1\0"+encode(record))).decode()
                      for r, k in signing.items()}
        proofs.append(dict(record=record, **signatures))
        previous = fingerprint(record)
    return {"cfg": cfg, "names": names, "proofs": proofs, "mapping_key": secrets.token_hex(32),
                 "uid": str(uuid4()), "patient": "SYN-"+secrets.token_hex(12)}


if __name__ == "__main__":
    # The isolated launcher creates both files with umask 077.
    directory = Path(__file__).absolute().parent
    probe = directory / "retention.py"
    if any(p.is_symlink() or p.stat().st_mode & 0o077 for p in (directory, probe)):
        raise PermissionError("retention input is not private")
    subprocess.run([sys.executable, "-IB", probe],
                   check=True, stdout=subprocess.DEVNULL)
    print(json.dumps([provision() for _ in range(3)]), flush=True)
