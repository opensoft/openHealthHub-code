"""Offline Rust build. This program runs only inside the immutable builder."""
from base64 import b64encode
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tomllib

WORK = Path.cwd() / "work"
CARGO = WORK / "cargo"
REGISTRY = Path("/usr/local/cargo/registry")
RUST = WORK / "durable-delivery"
CACHE = "index.crates.io-1949cf8c6b5b557f"
NOTICES = ("LICEN", "COPYING", "COPYRIGHT", "NOTICE", "UNLICENSE")
RESTRICTED = "Private evaluation. Check upstream rights and notices before redistribution."


def ensure(ok):
    if not ok:
        raise ValueError("unverified build")


def call(*args):
    return subprocess.check_output(args, timeout=15).decode().strip()


def stage():
    ensure(WORK == Path("/tmp/work") and os.getuid() == 65534)
    ensure(call("rustc", "-V").startswith("rustc 1.93.1 "))
    ensure(call("cargo", "-V").startswith("cargo 1.93.1 "))
    ensure(call("gcc", "-dumpfullversion") == "12.2.0")
    ensure(sys.version_info[:3] == (3, 11, 2))
    WORK.mkdir(mode=0o700)
    with tarfile.open(fileobj=sys.stdin.buffer, mode="r|") as source:
        for item in source:
            target = WORK/item.name
            ensure(item.isfile() and target.resolve().is_relative_to(WORK))
            ensure(target.parts[len(WORK.parts)] in {"durable-delivery", "route-authorization"})
            ensure(target.name in {"Cargo.toml", "Cargo.lock"} or target.suffix == ".rs")
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open("xb") as output:
                output.write(source.extractfile(item).read())
    ensure(not (RUST/"target").exists())
    for section in ("index", "cache"):
        shutil.copytree(REGISTRY/section, CARGO/"registry"/section)


def crate(name, checksum):
    data = (CARGO/"registry/cache"/CACHE/(name+".crate")).read_bytes()
    ensure(sha256(data).hexdigest() == checksum)
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        meta = tomllib.load(archive.extractfile(name+"/Cargo.toml"))["package"]
        ensure(meta["name"]+"-"+meta["version"] == name)
        notices = {}
        for item in archive:
            filename = Path(item.name).name
            if item.isfile() and filename.upper().startswith(NOTICES):
                notices[item.name] = archive.extractfile(item).read().decode()
    if not notices:
        ensure("Apache-2.0" in meta["license"])
        notices["see"] = "Rust licenses/Apache-2.0.txt. No separate license file in this crate."
    return {"digest": checksum, "license": meta["license"], "notices": notices}


def licenses():
    lock = (RUST/"Cargo.lock").read_bytes()
    ensure(sha256(lock).hexdigest() == "4f4fca2da7d2474f8f00d4c6baa2c93984c148c35cc128352b05094c76189204")
    entries = {}
    for package in tomllib.loads(lock.decode())["package"]:
        if "source" in package:
            ensure(package["source"] == "registry+https://github.com/rust-lang/crates.io-index")
            name = package["name"]+"-"+package["version"]
            entries[name] = crate(name, package["checksum"])
    ensure(len(entries) == 129)
    root = Path(call("rustc", "--print", "sysroot"))/"share/doc/rust"
    files = [root/"COPYRIGHT-library.html", *(root/"licenses").glob("*.txt")]
    rust = {str(path.relative_to(root)): path.read_text() for path in files}
    inventory = {"rust": rust, "crates": entries, "openHealthHub": RESTRICTED}
    return json.dumps(inventory, sort_keys=True, separators=(",", ":")).encode()


def compile_release():
    env = dict(os.environ, CARGO_HOME=str(CARGO), CARGO_INCREMENTAL="0", SOURCE_DATE_EPOCH="0",
               CARGO_PROFILE_RELEASE_STRIP="symbols", CARGO_NET_OFFLINE="true",
               RUSTFLAGS=f"--remap-path-prefix={WORK}=/build")
    subprocess.run(["cargo", "build", "--release", "--locked", "--offline", "-j", "3",
                    "--bin", "recovery"], cwd=RUST, env=env, check=True, timeout=535)
    return (RUST/"target/release/recovery").read_bytes()


if __name__ == "__main__":
    os.umask(0o077)
    stage()
    print(json.dumps({"notices.json": b64encode(licenses()).decode(),
                      "bin/recovery": b64encode(compile_release()).decode()}))
