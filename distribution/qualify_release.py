"""Verify each approved scenario using one immutable, independently endorsed release."""
from base64 import b64encode
import io
import json
import subprocess as sp
import tarfile
from uuid import uuid4

import accept as installation
from compile_check import Compilation
import drill
from lifecycle_check import conflicts, populated as with_restart, recovery
import seal
from target import check


def inspect_release(bundle):
    data, trusted, bootstrap = bundle
    meta, files = seal.verify(data, **trusted)
    check(files["seal.py"] == bootstrap, "untrusted bootstrap")
    with tarfile.open(mode="r:", fileobj=io.BytesIO(data)) as reader:
        check(reader.getnames() == sorted([*seal.FILES, seal.MANIFEST]), "distribution boundary")
        for item in reader:
            check(item.isfile() and not item.mtime and not item.uid and not item.gid, "encoding")
            blob = reader.extractfile(item).read()
            expected = files.get(item.name, seal.encode(meta))
            check(blob == expected, "member substitution")
    compiled = {name: files[name] for name in (seal.BINARY, seal.NOTICES)}
    Compilation().verify_files(compiled)
    print("Independent inventory", len(files), seal.digest_of(seal.encode(meta)), flush=True)


def install_app(bundle):
    data, trust, _ = bundle
    meta, files = seal.verify(data, **trust)
    prefix = "exchange_admin/"
    app = {k: b64encode(v).decode() for k, v in files.items() if k.startswith(prefix)}
    expected = {k.removeprefix(prefix): seal.digest_of(value)
                for k, value in files.items() if k.startswith(seal.ADMIN)}
    packet = seal.encode({"inputs": meta["inputs"], "files": app})
    launcher = drill.sites.launcher
    check(drill.sites.IMAGE == "sha256:"+meta["inputs"]["image"], "unverified bench")
    name = "ohh-012-app-"+uuid4().hex
    entry = "app_check.py"
    source = drill.build_release.read(meta["code"], "distribution/"+entry)
    script = launcher.gate().encode()+b"\n"+source
    transfer = seal.encode({entry: b64encode(script).decode("ascii")})+b"\n"+packet
    result = sp.run([*drill.sites.WEB, "--name", name, "-i", drill.sites.IMAGE, "timeout",
                     "-s", "KILL", "80", drill.sites.BENCH_PYTHON, "-IBu", "-c",
                     launcher.BOOT, entry], input=transfer, timeout=100,
                    capture_output=True, check=False)
    launcher.removed(name)
    check(result.returncode == 0, "offline app installation")
    check(json.loads(result.stdout.splitlines()[-1]) == expected, "installed client files")
    print("Offline administration installation", len(expected), "matching members", flush=True)


def fresh(bundle, packages):
    records = [drill.acceptance(bundle, packages, installation.installed) for _ in range(2)]
    installation.Fresh().verify_records(records)


def populated(bundle, packages):
    record = drill.acceptance(bundle, packages, with_restart)
    check(record["removed"], "incomplete recovery")


def accept(bundle, packages):
    inspect_release(bundle)
    install_app(bundle)
    fresh(bundle, packages)
    populated(bundle, packages)
    recovery(bundle)
    conflicts(bundle)
