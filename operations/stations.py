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

from intake import CleanupHeld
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

    def send(self, line, seconds=10):
        require(b"\n" not in line and len(line) < 131072)
        end = time.monotonic()+seconds
        fd = self.child.stdin.fileno()
        os.set_blocking(fd, False)
        packet = memoryview(line+b"\n")
        while packet:
            left = end-time.monotonic()
            if left <= 0 or not select.select([], [fd], [], left)[1]:
                raise TimeoutError("station")
            try:
                count = os.write(fd, packet)
            except BlockingIOError:
                continue
            require(count > 0)
            packet = packet[count:]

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


def profile(args):
    target = ["--tmpfs", "/run/openhealthhub:rw,exec,nosuid,nodev,"
              "uid=65534,gid=65534,mode=0700,size=448m"]
    require(args[-2:] == target)
    return args[:-2]


@contextmanager
def station(role):
    import sandbox
    from drill import sites
    members = (*MODULES[role], role+".py", "telemetry.py", "incidents.py")
    source = sites.launcher.gate()+BOOT+"import "+role+"\n"+role+".main()\n"
    name = "ohh-014-"+uuid4().hex
    command = [*profile(sandbox.profile("target")), "--name", name,
               "--label", "ohh.007="+name, "-i", sandbox.image("target"),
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
            try:
                sites.launcher.cleanup([(name, child)])
            except (RuntimeError, OSError, subprocess.SubprocessError):
                raise CleanupHeld() from None


def receive_current(channel, key, slot, observe, fault):
    fresh = observe()
    channel.send(sign(key, slot, fresh).hex().encode())
    row = json.loads(channel.read())
    require(row["stale"] is False and row["age"] == 0)
    require(all(row[k] == fresh[k] for k in PUBLIC))
    require(row["ready"] is (fault == ["receipt"]))
    return row, fresh


def watch(observe, cause):
    key = secrets.token_bytes(32)
    fault = ["service", "storage"] if cause == "service" else [cause]
    with station("receiver") as channel:
        channel.send(key.hex().encode())
        require(channel.read() == "listening")
        start, _ = receive_current(channel, key, 0, observe, fault)
        require(start["opened"] == start["incidents"] == fault and not start["cleared"])
        first, stale = (json.loads(channel.read()) for _ in range(2))
        require(first["age"] == 5 and first["stale"] is False and not first["opened"])
        require(stale["age"] == 10 and stale["opened"] == ["observation"] and
                stale["stale"] is True and all(stale[k] is None for k in (*PUBLIC, "ready")))
        # Only a new observation after two verified samples may drive diagnosis.
        pending, _ = receive_current(channel, key, 3, observe, fault)
        require(not pending["opened"] and not pending["cleared"])
        require(pending["incidents"] == sorted([*fault, "observation"]))
        collected = time.monotonic()
        row, fresh = receive_current(channel, key, 4, observe, fault)
        received = time.monotonic()
        require(row["incidents"] == fault and row["cleared"] == ["observation"] and not row["opened"])
    handoff = time.monotonic()
    require(handoff-collected < 10 and handoff-received < 1)
    view = {k: row[k] for k in (*PUBLIC, "age", "stale")} | {"progress": fresh["progress"]}
    return view, {"opened": start["opened"], "age": stale["age"], "missing": stale["stale"]}
