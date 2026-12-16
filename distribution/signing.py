"""Single-use endorsement. Input is one approved SHA-256 digest only."""
import json
import os
import re
import subprocess
import sys

OPENSSL = "/usr/bin/openssl"


def openssl(*arguments, descriptors=()):
    return subprocess.check_output([OPENSSL, *arguments], pass_fds=descriptors,
                                   stderr=subprocess.DEVNULL, timeout=5)


def sign(digest):
    if not re.fullmatch("[0-9a-f]{64}", digest):
        raise ValueError("digest")
    with os.fdopen(os.memfd_create("ephemeral"), "wb") as key, \
            os.fdopen(os.memfd_create("message"), "wb") as message:
        key_path = f"/proc/self/fd/{key.fileno()}"
        openssl("genpkey", "-algorithm", "ED25519", "-out", key_path, descriptors=(key.fileno(),))
        public = openssl("pkey", "-in", key_path, "-pubout", "-outform", "DER",
                         descriptors=(key.fileno(),))
        message.write(b"openHealthHub/offline/v1\x00" + bytes.fromhex(digest))
        message.flush()
        proof = openssl("pkeyutl", "-sign", "-inkey", key_path, "-rawin", "-in",
                        f"/proc/self/fd/{message.fileno()}",
                        descriptors=(key.fileno(), message.fileno()))
    return {"signer": public.hex(), "signature": proof.hex(), "digest": digest}


if __name__ == "__main__":
    print(json.dumps(sign(sys.stdin.read(65))))
