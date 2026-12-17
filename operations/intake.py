"""Trusted external launcher for a closed operations release on private Linux."""
from contextlib import ExitStack, contextmanager
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tarfile
import tempfile

OPS = "code/operations/"
GUIDE = OPS+"operator.md"
INDEX = "operations.json"
BUNDLES = ("base.tar", "base.json", "delta.tar", "delta.json")
CONTRACTS = ("spec/contracts/upstreams.lock.json", "spec/contracts/v1/openchart-mapping.json")
SOURCES = {
    "ci": "preflight retention delivery",
    "distribution": "sandbox seal service install configuration drill build_release target "
                    "test_configuration test_release accept adapters/channel",
    "installed": "run approval abandon inputs site committed siteio observer fresh ended",
    "frappe_qualification": "run screen_run site",
    "recovery": "rehearse probe installed_cases installed_history qualify guarded schedule",
    "upgrades": "compatibility console13 coordinator installed_check migration progress "
                "rehearsal release_pair rollback session trusted",
    "operations": "procedures operator_process incidents telemetry receiver monitor broker "
                  "stations rehearsal14 intake"
}
MODULES = frozenset("code/"+area+"/"+name+".py"
                    for area, names in SOURCES.items() for name in names.split())
MEMBERS = MODULES | {GUIDE, *BUNDLES, *CONTRACTS}
LIMIT = 16*1024*1024
RUNTIME = Path("/run/user")/str(os.getuid())


class CleanupHeld(RuntimeError):
    def __init__(self):
        super().__init__("cleanup")


def require(condition):
    if not condition:
        raise ValueError("unverified operations package")


def digest(data):
    return sha256(data).hexdigest()


def canonical(item):
    return json.dumps(item, separators=(",", ":"), sort_keys=True, allow_nan=False).encode()


def describe(source, files):
    require(type(source) is str and re.fullmatch("[0-9a-f]{40}", source) and source != "0"*40)
    require(files.keys() == MEMBERS and all(files.values()))
    return {"version": "0.14.0", "source": source,
            "digests": {k: digest(v) for k, v in files.items()}}


def material(text, size):
    require(type(text) is str and len(text) == size*2 and re.fullmatch("[0-9a-f]+", text))
    return bytes.fromhex(text)


def authorize(proof):
    require(type(proof) is dict and proof.keys() == {"signer", "signature", "digest"})
    return {"signer": digest(material(proof["signer"], 44)), "digest": proof["digest"]}


def checked_runtime(info, mounts, resolved):
    require(resolved == RUNTIME and info.st_uid == os.getuid())
    require(stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o700)
    matching = [line.partition(" - ")[2].split()[0] for line in mounts.splitlines()
                if line.split()[4] == str(RUNTIME)]
    require(matching == ["tmpfs"])
    return RUNTIME


def staging_parent():
    return checked_runtime(RUNTIME.lstat(), Path("/proc/self/mountinfo").read_text(),
                           RUNTIME.resolve(strict=True))


@contextmanager
def private_stage():
    manager = tempfile.TemporaryDirectory(dir=staging_parent())
    home = manager.__enter__()
    try:
        yield home
    finally:
        try:
            manager.__exit__(*sys.exc_info())
        except OSError:
            raise CleanupHeld() from None


def signature(data, proof, approval):
    require(approval == authorize(proof) and digest(data) == proof["digest"])
    key = material(proof["signer"], 44)
    require(key.startswith(bytes.fromhex("302a300506032b6570032100")))
    message = b"openHealthHub/offline/v1\0"+material(approval["digest"], 32)
    with ExitStack() as descriptors:
        files = []
        for blob in (key, message, material(proof["signature"], 64)):
            fd = os.memfd_create("approval")
            descriptors.callback(os.close, fd)
            require(os.write(fd, blob) == len(blob))
            os.lseek(fd, 0, os.SEEK_SET)
            files.append(fd)
        public, payload, signature_path = (f"/proc/self/fd/{fd}" for fd in files)
        check = subprocess.run(["/usr/bin/openssl", "pkeyutl", "-verify", "-pubin",
                                "-keyform", "DER", "-inkey", public, "-rawin", "-in",
                                payload, "-sigfile", signature_path], pass_fds=files, env={},
                               timeout=5, capture_output=True, check=False)
        require(check.returncode == 0)


def unpack(raw):
    files = {}
    start = 0
    for name in sorted(MEMBERS | {INDEX}):
        size = raw[start+124:start+135]
        require(re.fullmatch(rb"[0-7]{11}", size))
        length = int(size, 8)
        header = tarfile.TarInfo(name)
        header.size, header.mode = length, 0o400
        require(raw[start:start+512] == header.tobuf(format=tarfile.USTAR_FORMAT))
        start += 512
        end = start+length
        start = end+(-length % 512)
        require(start <= len(raw) and not any(raw[end:start]))
        files[name] = raw[end-length:end]
    require(len(raw) == start+1024+(-(start+1024) % tarfile.RECORDSIZE) and not any(raw[start:]))
    return files


def opened(data, proof, approval):
    require(type(data) is bytes and 0 < len(data) <= LIMIT)
    signature(data, proof, approval)
    files = unpack(data)
    claim = files.pop(INDEX)
    meta = json.loads(claim)
    require(type(meta) is dict and canonical(describe(meta.get("source"), files)) == claim)
    return meta, files


def private_bytes(path, limit):
    require(path.resolve() == path)
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == os.getuid())
        require(0 < info.st_size <= limit and not info.st_mode & 0o077)
        data = stream.read(limit+1)
        require(len(data) == info.st_size)
        return data


def archive():
    return private_bytes(Path(__file__).resolve().with_name("operations.tar"), LIMIT)


def controller(home, peers, identity):
    command = [sys.executable, "-IBu", OPS+"rehearsal14.py", peers]
    settings = {"HOME": home, "PATH": "/usr/bin:/bin",
                "GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0"}
    try:
        result = subprocess.run(command, cwd=home, input=canonical(identity), env=settings,
                                timeout=2400, check=False, capture_output=True)
    except subprocess.TimeoutExpired:
        raise CleanupHeld() from None
    if result.returncode < 0 or result.returncode == 2:
        raise CleanupHeld()
    return result


def launch(peers, record):
    require(type(record) is dict and record.keys() == {"approval", "proof", "launcher", "guide"})
    require(record["launcher"] == digest(Path(__file__).read_bytes()))
    meta, files = opened(archive(), record["proof"], record["approval"])
    require(record["guide"] == meta["digests"][GUIDE])
    require(record["launcher"] == meta["digests"][OPS+"intake.py"])
    require(Path(peers).is_absolute() and Path(peers).resolve() == Path(peers))
    with private_stage() as home:
        for name in MEMBERS:
            dest = Path(home)/name
            dest.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            with dest.open("xb") as stream:
                stream.write(files[name])
            dest.chmod(0o400)
            require(digest(dest.read_bytes()) == meta["digests"][name])
        identity = dict(record["approval"], source=meta["source"], guide=record["guide"],
                        launcher=record["launcher"], manifest=digest(canonical(meta)))
        result = controller(home, peers, identity)
        require(result.returncode == 0 and not result.stderr and len(result.stdout) <= 32768)
        report = json.loads(result.stdout)
        require(report["identity"] == identity)
        return report


def main():
    os.umask(0o077)
    try:
        require(len(sys.argv) == 2)
        raw = sys.stdin.buffer.read(2049)
        require(0 < len(raw) <= 2048)
        record = json.loads(raw)
        require(raw == canonical(record))
        result = launch(sys.argv[1], record)
        print(canonical(result).decode())
    except CleanupHeld:
        raise SystemExit("cleanup") from None
    except (ValueError, LookupError, OSError, TypeError, RuntimeError, subprocess.SubprocessError):
        raise SystemExit("operations qualification held") from None


if __name__ == "__main__":
    main()
