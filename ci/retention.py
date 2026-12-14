"""Mandatory in-namespace entry probe. Never accepts externally supplied paths."""
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import time

DAY = 86400


def require(ok):
    if not ok:
        raise SystemExit("disposable custody check failed")


class Custody:
    """Clock probe for the two retention classes under a shorter PID 1 deadline."""

    def __init__(self, root, start):
        self.root = root
        self.start = self.last = start
        self.retired = False

    def check(self, now, *, teardown=False):
        teardown = teardown or now < self.last
        self.last = max(self.last, now)
        age = self.last - self.start
        self.retired |= teardown or age >= DAY
        for name in ("credential", "key", "ledger", "backup", "audit", "export"):
            evidence = name in ("audit", "export")
            if teardown or (age >= 30 * DAY if evidence else self.retired):
                (self.root / name).unlink(missing_ok=True)
        return not self.retired


def probe(root):
    def openssl(*args, data=None):
        return subprocess.run(["openssl", *args], input=data, capture_output=True, check=True).stdout

    def provision():
        key = openssl("genpkey", "-algorithm", "ED25519")
        record = os.urandom(32)
        (root / "key").write_bytes(key)
        (root / "ledger").write_bytes(record)
        (root / "backup").write_bytes(record)
        (root / "credential").write_bytes(os.urandom(32))
        (root / "audit").write_text("count=1")
        (root / "export").write_text("count=1")
        return key

    first = provision()
    payload = root / "ledger"
    signature = openssl("pkeyutl", "-sign", "-rawin", "-inkey", str(root / "key"),
                        "-in", str(payload))
    (root / "signature").write_bytes(signature)

    def verify():
        return subprocess.run(["openssl", "pkeyutl", "-verify", "-rawin",
                               "-inkey", str(root / "key"), "-in", str(payload),
                               "-sigfile", str(root / "signature")], capture_output=True).returncode

    require(verify() == 0)
    saved = payload.read_bytes()
    second = provision()
    payload.write_bytes(saved)
    require(first != second and verify() == 1)
    (root / "signature").unlink()
    clock = Custody(root, 0)
    require(clock.check(DAY - 1) and len(list(root.iterdir())) == 6)
    require(not clock.check(DAY))
    require({p.name for p in root.iterdir()} == {"audit", "export"})
    require(not clock.check(30 * DAY - 1) and len(list(root.iterdir())) == 2)
    require(not clock.check(30 * DAY) and not any(root.iterdir()))
    require(not clock.check(1))
    provision()
    require(not Custody(root, 0).check(1, teardown=True))
    require(not any(root.iterdir()))
    print("Fresh trust rejects prior signature. Teardown, 24h and day-30 boundaries verified.", flush=True)


def main():
    os.umask(0o077)
    runpy.run_path("/preflight.py")
    require(any(row.split()[1:3] == ["/tmp", "tmpfs"]
                for row in Path("/proc/mounts").read_text().splitlines()))
    with tempfile.TemporaryDirectory(dir="/tmp") as path:
        root = Path(path)
        probe(root)
        if sys.argv[1:] == ["abandon"]:
            for name in ("ledger", "key", "credential", "backup", "audit", "export"):
                (root / name).write_bytes(os.urandom(32))
            print("Watchdog armed with disposable canaries", flush=True)
            time.sleep(40)
            raise SystemExit("independent deadline missed")


if __name__ == "__main__":
    main()
