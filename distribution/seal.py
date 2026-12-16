"""Trusted out-of-band bootstrap. Authenticate before reading any member."""
from hashlib import sha256
import json
import os
import re
import subprocess
import tarfile
import sys
from zipfile import ZipFile

VERSION = "0.12.0"
BUILDER = "ff314e7df746d1242ad7367fc4235ba1ab85ccb3b82354f3c7e4f69bbc13714b"
RUNTIME = "58b2a170d8479fb2eb87cbdcb3181118705b3a8eb868ff71cd9b41cbb336a3cc"
PEERS = "7139d3ca7649d265498baba9d8fa470541fc9ec955eecd4d8d389c150291b4e1"
LOCK = "4f4fca2da7d2474f8f00d4c6baa2c93984c148c35cc128352b05094c76189204"
CONTRACTS = {
    "facts_pin": "716d24015cb1a25455241f54681435ee1b79bad0bc028c3438e1710b4317da73",
    "link_pin": "82d87592de7101a5aa0ac4a4c926a4c5ebced906f48508ca4961685905f600a3",
    "mapping_pin": "b29b3169874e0e5a372c8af6e90874ef360c635d81a443667d8891a5ee01168b",
}
INPUTS = {
    "frappe": "15.128.0", "image": PEERS, "setuptools": "84.2.1",
    "pip": "26.3", "wheel": "0.48.0",
    "frappe_license": "bc6001a54ffcc4ab520424d7dbb85b293578efcdcb7d8f8055e00dddf942e5d7",
    "peer_license": "c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4",
    "upstreams": "e53c186cb1f8990e02f30f73f8c9572ef849363ab08d3cf1ddfc8d9712d2a78d",
    "chart": ["0.1.0", "d83fbd56c2872395c2e71eab135dd441d3fd34652f6e25458968e84153a9201f"],
    "practice": ["0.1.0", "52697d4ad6b988fae22f3b7cdb49c485ef5c505b891d170137944ba8294030ad"],
}
ADMIN = "exchange_admin/exchange_admin/"
BINARY = "bin/recovery"
NOTICES = "notices.json"
MANIFEST = "manifest.json"
FILES = frozenset({
    BINARY, NOTICES, "operator.md", "seal.py", "service.py", "install.py",
    "configuration.py", "migration.md", "supervision.json", "schema.json", "example.json",
    "participant/client.py", "participant/session.py", "adapters/observer.py",
    "adapters/channel.py", "exchange_admin/pyproject.toml",
    *(ADMIN + name for name in (
        "__init__.py", "exchange_admin/__init__.py", "api.py", "broker.py", "hooks.py",
        "modules.txt", "screen.py", "screen.js", "screen.css", "screen.html", "session.py")),
})
DOMAIN = b"openHealthHub/offline/v1\x00"
LIMIT = 24 * 1024 * 1024
OPENSSL = "/usr/bin/openssl"


class Refusal(ValueError):
    """Only fixed diagnostic categories may appear at the operator boundary."""


def require(condition, category):
    if not condition:
        raise Refusal(category)


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def digest_of(data):
    return sha256(data).hexdigest()


def manifest(code, files):
    require(isinstance(code, str) and re.fullmatch("[a-f0-9]{40}", code), "source")
    require(set(files) == FILES, "inventory")
    return {
        "version": VERSION, "code": code,
        "assembly": "83b1d50f74c7bd942454aff017fad282c693eaa6",
        "specification": "5a2ef605d13f6d181a9dc1ba345a6072f55ce8a5",
        "schema": {"plan": 1, "recovery": 1, "administration": "0.1.0"},
        "contracts": dict(CONTRACTS, facts="2.0", link="1.0", profile="openchart-billing-v1"),
        "platform": {"os": "Debian 12.15 linux/amd64", "image": RUNTIME, "python": "3.12.16",
                     "postgres": "15.20", "openssl": "3.0.22", "libseccomp": "2.5.4"},
        "toolchain": {"image": BUILDER, "rustc": "1.93.1", "cargo": "1.93.1",
                      "python": "3.11.2", "gcc": "12.2.0", "cargo_lock": LOCK,
                      "profile": "release", "offline": True},
        "inputs": INPUTS,
        "restrictions": "Private isolated qualification only. Redistribution rights unverified.",
        "sha256": {path: digest_of(data) for path, data in files.items()},
    }


def header(name, size):
    info = tarfile.TarInfo(name)
    info.size = size
    info.mode = 0o500 if name == BINARY else 0o400
    return info.tobuf(format=tarfile.USTAR_FORMAT)


def archive(files):
    result = bytearray()
    for name, content in sorted(files.items()):
        result.extend(header(name, len(content)))
        result.extend(content)
        result.extend(bytes(-len(content) % 512))
    result.extend(bytes(1024))
    result.extend(bytes(-len(result) % tarfile.RECORDSIZE))
    require(len(result) <= LIMIT, "size")
    return bytes(result)


def inspect_archive(data):
    # Parse only fixed USTAR headers in the one allowed order. No extraction,
    # extension records, decompression, paths or sizes supplied to a filesystem.
    require(0 < len(data) <= LIMIT, "size")
    offset = 0
    files = {}
    for name in sorted(FILES | {MANIFEST}):
        width = data[offset + 124:offset + 135]
        require(re.fullmatch(b"[0-7]{11}", width), "inventory")
        size = int(width, 8)
        require(size <= len(data) and data[offset:offset + 512] == header(name, size), "inventory")
        offset += 512
        files[name] = data[offset:offset + size]
        offset += size + (-size % 512)
    require(data == archive(files), "encoding")
    claimed = files.pop(MANIFEST)
    try:
        source = json.loads(claimed)["code"]
    except (KeyError, ValueError, TypeError, RecursionError):
        raise Refusal("manifest") from None
    expected = manifest(source, files)
    require(claimed == encode(expected), "manifest")
    return expected, files


def material(text, length, category):
    require(isinstance(text, str) and len(text) == 2 * length and
            re.fullmatch("[0-9a-f]+", text), category)
    return bytes.fromhex(text)


def authentic(public, signature, message):
    descriptors = []
    try:
        for value in (public, signature, message):
            descriptor = os.memfd_create("verification")
            descriptors.append(descriptor)
            require(os.write(descriptor, value) == len(value), "verification")
        key, proof, content = (f"/proc/self/fd/{fd}" for fd in descriptors)
        result = subprocess.run(
            [OPENSSL, "pkeyutl", "-verify", "-pubin", "-keyform", "DER", "-inkey",
             key, "-rawin", "-in", content, "-sigfile", proof],
            pass_fds=descriptors, timeout=5, capture_output=True, check=False)
        return result.returncode == 0
    finally:
        for descriptor in descriptors:
            os.close(descriptor)


def verify(data, *, digest, signer, signature):
    require(len(data) <= LIMIT and digest_of(data) == digest, "digest")
    public = material(signer, 44, "signer")
    require(public.startswith(bytes.fromhex("302a300506032b6570032100")), "signer")
    proof = material(signature, 64, "signature")
    require(authentic(public, proof, DOMAIN + bytes.fromhex(digest)), "signature")
    return inspect_archive(data)


def request(stream):
    line = stream.readline(8192)
    fields = {"action", "digest", "signer", "signature", "inputs", "size", "plan", "store"}
    header = json.loads(line)
    require(isinstance(header, dict) and header.keys() == fields and
            line == encode(header) + b"\n", "protocol")
    for name, limit in (("size", LIMIT), ("plan", 16384), ("store", 16384)):
        require(type(header[name]) is int and 0 < header[name] <= limit, "protocol")
    return header


def emit(value):
    sys.stdout.buffer.write(encode(value)+b"\n")
    sys.stdout.buffer.flush()


def operate(stream):
    # Only the trusted operator writes this pipe, including the independently
    # supplied digest and signer. The archive cannot set any approval field.
    header = request(stream)
    data = stream.read(header["size"])
    _, files = verify(data, **{k: header[k] for k in ("digest", "signer", "signature")})
    plan = stream.read(header["plan"])
    store = stream.read(header["store"])
    require((len(plan), len(store)) == (header["plan"], header["store"]), "protocol")
    # Authenticate first. Anonymous storage dies even on an uncatchable stop.
    with os.fdopen(os.memfd_create("operator"), "w+b") as module:
        with ZipFile(module, "w") as library:
            for name in ("configuration.py", "install.py", "service.py"):
                library.writestr(name, files[name])
        module.flush()
        sys.path.insert(0, f"/proc/self/fd/{module.fileno()}")
        import install
        install.operate(header, files, plan, store)


if __name__ == "__main__":
    os.umask(0o077)
    sys.modules["seal"] = sys.modules[__name__]
    try:
        operate(sys.stdin.buffer)
    except Refusal as failure:
        emit({"error": str(failure)})
        raise SystemExit(1) from None
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, subprocess.SubprocessError):
        emit({"error": "unavailable"})
        raise SystemExit(1) from None
