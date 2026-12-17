"""Reproduce a versioned release from the selected code commit, then endorse once."""
from base64 import b64decode
import json
import os
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
CODE = HERE.parent
sys.path.insert(0, str(HERE))
import sandbox
import seal

ROOTS = ("durable-delivery", "route-authorization")
COMPILED = {seal.BINARY, seal.NOTICES}


def git(*args):
    return subprocess.check_output(["git", "--no-optional-locks", "--no-replace-objects",
                                    "-C", CODE, *args], timeout=30, stderr=subprocess.DEVNULL)


def revision():
    head = git("rev-parse", "HEAD").decode().strip()
    seal.require(not git("status", "--porcelain"), "uncommitted")
    return head


def read(code, path):
    return git("show", code+":"+path)


def compiler_inputs(code):
    names = ["durable-delivery/Cargo.lock"]
    for root in ROOTS:
        names.append(root+"/Cargo.toml")
        sources = git("ls-tree", "-r", "--name-only", code, "--", root+"/src").decode()
        names.extend(name for name in sources.splitlines() if name.endswith(".rs") and
                     "/bin/exchange/" not in name)
    files = {name: read(code, name) for name in names}
    seal.require(seal.digest_of(files[names[0]]) == seal.LOCK, "dependency")
    return seal.archive(files)


def compile_once(code):
    result = sandbox.private_job("build", read(code, "distribution/compiler.py"), compiler_inputs(code))
    files = {name: b64decode(data, validate=True) for name, data in json.loads(result).items()}
    seal.require(files.keys() == COMPILED and files[seal.BINARY].startswith(b"\x7fELF"), "compiler")
    return files


def twice(code):
    first = compile_once(code)
    second = compile_once(code)
    seal.require(first == second, "reproducibility")
    return first


def source_path(name):
    if name.startswith(("participant/", "exchange_admin/")):
        return name
    if name == "adapters/observer.py":
        return "installed/observer.py"
    return "distribution/" + name


def package(code, files):
    metadata = seal.manifest(code, files)
    return seal.archive(files | {seal.MANIFEST: seal.encode(metadata)})


def build(code):
    files = {name: read(code, source_path(name)) for name in seal.FILES - COMPILED}
    return package(code, files | compile_once(code))


def release(code):
    first = build(code)
    second = build(code)
    seal.require(first == second, "reproducibility")
    seal.inspect_archive(first)
    identity = seal.digest_of(first).encode()
    endorsement = sandbox.private_job("sign", read(code, "distribution/signing.py"), identity)
    approval = json.loads(endorsement)
    seal.require(approval["digest"].encode() == identity, "attestation")
    seal.verify(first, **approval)
    return first, approval


def publish():
    code = revision()
    seal.require(code == "e484df1a202ad7ab2b8f1acee78af8686518f116", "source")
    folder = Path.cwd()/("openhealthhub-"+seal.VERSION)
    data, approval = release(code)
    folder.mkdir(mode=0o700)
    (folder/("openhealthhub-"+seal.VERSION+".tar")).write_bytes(data)
    (folder/"signature").write_text(approval["signature"])
    # The sender must convey both of these separately through trusted channels.
    (folder/"signer.der").write_bytes(bytes.fromhex(approval["signer"]))
    (folder/"seal.py").write_bytes(read(code, "distribution/seal.py"))
    print(code, approval["digest"], seal.digest_of((folder/"signer.der").read_bytes()))


if __name__ == "__main__":
    os.umask(0o077)
    if len(sys.argv) != 1:
        raise SystemExit("run without arguments in a private delivery directory")
    try:
        publish()
    except (OSError, ValueError, subprocess.SubprocessError):
        raise SystemExit("release refused") from None
