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


def purge(root, age, *, teardown=False):
    # The independent runtime deadline is much shorter than either ceiling.
    # The only longer-lived class allowed by the design is a redacted export.
    for name in ("key", "ledger", "backup", "export"):
        limit = (30 if name == "export" else 1) * DAY
        if teardown or age >= limit:
            (root / name).unlink(missing_ok=True)


def probe(root):
    def openssl(*args, data=None):
        return subprocess.run(["openssl", *args], input=data, capture_output=True, check=True).stdout

    def provision():
        key = openssl("genpkey", "-algorithm", "ED25519")
        record = os.urandom(32)
        (root / "key").write_bytes(key)
        (root / "ledger").write_bytes(record)
        (root / "backup").write_bytes(record)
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
    purge(root, DAY - 1)
    require(len(list(root.iterdir())) == 4)
    purge(root, DAY)
    require(list(root.iterdir()) == [root / "export"])
    purge(root, 30 * DAY - 1)
    require((root / "export").exists())
    purge(root, 30 * DAY)
    require(not any(root.iterdir()))
    provision()
    purge(root, 1, teardown=True)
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
            for name in ("ledger", "key", "backup", "export"):
                (root / name).write_bytes(os.urandom(32))
            print("Watchdog armed with disposable canaries", flush=True)
            time.sleep(40)
            raise SystemExit("independent deadline missed")


if __name__ == "__main__":
    main()
