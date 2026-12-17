"""Two disposable, unprivileged stations. No service key or host mounts."""
from base64 import b64encode
from contextlib import contextmanager
import json
import os
from pathlib import Path
import secrets
import select
import subprocess
import time
from uuid import uuid4

from telemetry import PUBLIC, encode, require, sign

HERE = Path(__file__).resolve().parent
BOOT = """
import base64, json, sys
from pathlib import Path
files = json.loads(sys.stdin.buffer.readline(131072))
for filename, source in files.items():
    with Path(filename).open('xb') as f:
        f.write(base64.b64decode(source, validate=True))
sys.path.insert(0, '/tmp')
"""
MODULES = {"operator_process": ("procedures.py", "operator.md"), "receiver": ()}


class Wire:
    def __init__(self, child):
        self.child = child
        self.buffer = bytearray()

    def send(self, line):
        require(b"\n" not in line)
        self.child.stdin.write(line+b"\n")
        self.child.stdin.flush()

    def read(self, seconds=20):
        end = time.monotonic()+seconds
        stream = self.child.stdout
        while b"\n" not in self.buffer:
            left = end-time.monotonic()
            require(left > 0 and select.select([stream], [], [], left)[0])
            part = os.read(stream.fileno(), 4096)
            require(part and len(part)+len(self.buffer) <= 8192)
            self.buffer.extend(part)
        line, _, self.buffer = self.buffer.partition(b"\n")
        require(0 < len(line) <= 2048)
        return line.decode("ascii")


@contextmanager
def station(role):
    import sandbox
    from drill import sites
    members = (*MODULES[role], role+".py", "telemetry.py", "incidents.py")
    source = sites.launcher.gate()+BOOT+"import "+role+"\n"+role+".main()\n"
    name = "ohh-014-"+uuid4().hex
    command = [*sandbox.profile("target")[:-2], "--name", name, "-i", sandbox.image("target"),
               "timeout", "-s", "KILL", "400", "python3", "-IBu", "-c", source]
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as child:
        wire = Wire(child)
        try:
            require(wire.read().startswith("Loopback verified,"))
            require(wire.read().endswith("boundaries verified."))
            wire.send(encode({k: b64encode((HERE/k).read_bytes()).decode() for k in members}))
            yield wire
            child.stdin.close()
            require(child.wait(10) == 0 and not wire.buffer and not child.stdout.read(1))
        finally:
            if child.poll() is None:
                child.stdin.close()
                try:
                    child.wait(12)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()
            sites.launcher.removed(name)


def watch(observe, cause):
    key = secrets.token_bytes(32)
    fault = sorted(["service", "storage"] if cause == "service" else [cause])
    with station("receiver") as channel:
        channel.send(key.hex().encode())
        require(channel.read() == "listening")
        for slot in range(2):
            fresh = observe()
            channel.send(sign(key, slot, fresh).hex().encode())
            row = json.loads(channel.read())
            if slot == 0:
                opened = row["opened"]
            require(row["opened"] == ([] if slot else fault) and row["incidents"] == fault)
            require(row["stale"] is False and row["age"] == 0 and not row["cleared"])
            require(all(row[k] == fresh[k] for k in PUBLIC))
            require(row["ready"] is (cause == "receipt"))
        first, stale = (json.loads(channel.read()) for _ in range(2))
        require(first["age"] == 5 and first["stale"] is False and not first["opened"])
        require(stale["age"] == 10 and stale["opened"] == ["observation"] and
                stale["stale"] is True and all(stale[k] is None for k in (*PUBLIC, "ready")))
    view = {k: row[k] for k in (*PUBLIC, "age", "stale")} | {"progress": fresh["progress"]}
    return view, {"opened": opened, "age": stale["age"], "missing": stale["stale"]}
