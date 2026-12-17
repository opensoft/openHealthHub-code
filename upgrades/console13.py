"""Private pipe with independent trust pins and bounded writes."""
from base64 import b64encode
import json
import os
from pathlib import Path
import select
import subprocess
import time

import release_pair
import seal
from seal import require
import trusted

HERE = Path(__file__).resolve().parent
TRUSTED = """
import base64, os, sys, zipfile
with os.fdopen(os.memfd_create("approved"), "w+b") as f:
    with zipfile.ZipFile(f, "w") as z:
        for name, content in bootstrap.items():
            z.writestr(name,base64.b64decode(content,validate=True))
    f.flush()
    sys.path.insert(0, f"/proc/self/fd/{f.fileno()}")
    import trusted
    trusted.main(approval)
"""


def entry(approval):
    release_pair.validate_approval(approval)
    sources = {"seal.py": Path(seal.__file__), "release_pair.py": HERE/"release_pair.py",
               "trusted.py": HERE/"trusted.py"}
    encoded = {key: b64encode(path.read_bytes()).decode("ascii") for key, path in sources.items()}
    return "approval="+repr(approval)+"\nbootstrap="+repr(encoded)+"\n"+TRUSTED


def packet(action, releases, settings, plan, reports, decision, expected):
    original, upgrade = releases
    configuration, keys = settings
    chunks = [original[0], upgrade[0], seal.encode(configuration), seal.encode(keys)]
    header = {"action": action, "base": original[1], "change": upgrade[1],
              "sizes": list(map(len, chunks)), "plan": plan, "reports": reports,
              "decision": decision, "expected": expected}
    return seal.encode(header)+b"\n"+b"".join(chunks)


def send(stream, data, seconds):
    deadline = time.monotonic()+seconds
    descriptor = stream.fileno()
    os.set_blocking(descriptor, False)
    try:
        remaining = memoryview(data)
        while remaining:
            wait = deadline-time.monotonic()
            if wait <= 0 or not select.select([], [descriptor], [], wait)[1]:
                raise TimeoutError("operator")
            remaining = remaining[os.write(descriptor, remaining):]
    finally:
        os.set_blocking(descriptor, True)


def discard(proc):
    try:
        proc.stdin.close()
        proc.wait(timeout=2)
    except (OSError, subprocess.TimeoutExpired):
        proc.kill()
        proc.wait()
    finally:
        proc.stdout.close()


class Console:
    def __init__(self, target, upgrade, plan, approval):
        self.target = target
        self.prior = (target.data, target.trust)
        self.meta, self.files = trusted.authorized(*upgrade, plan, approval)
        _, previous = release_pair.original(*self.prior)
        require(previous["seal.py"] == Path(seal.__file__).read_bytes(), "bootstrap")
        self.upgrade = upgrade
        self.plan = plan
        self.approval = approval
        self.expected = seal.digest_of(seal.encode(plan))
        self.argv = ["docker", "exec", "-i", target.id, "python3", "-IBu", "-c", entry(approval)]

    def reopen(self, stamp):
        require(any(seal.material(stamp, 32, "progress")), "progress")
        next_client = Console(self.target, self.upgrade, self.plan, self.approval)
        next_client.expected = stamp
        return next_client

    def data(self, action, reports, decision=None):
        settings = (self.target.plan, self.target.keys)
        return packet(action, (self.prior, self.upgrade), settings, self.plan, reports,
                      decision or {}, self.expected)

    def command(self, action, reports, decision=None, refuse=False):
        result = subprocess.run(self.argv, input=self.data(action, reports, decision),
                                capture_output=True, timeout=35, check=False)
        require(not result.stderr and result.returncode == int(refuse), "operator")
        require(result.stdout.count(b"\n") == 1, "protocol")
        row = json.loads(result.stdout)
        if refuse:
            require(row.keys() == {"error"} and row["error"] in trusted.CATEGORIES | {"hold"}, "response")
        else:
            require("error" not in row, "response")
            if action == "advance":
                self.expected = row["stamp"]
        return row

    def open(self, action, reports, decision=None):
        data = self.data(action, reports, decision)
        proc = subprocess.Popen(self.argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL)
        try:
            send(proc.stdin, data, 4 if decision else 20)
            return proc
        except (OSError, ValueError):
            discard(proc)
            raise
