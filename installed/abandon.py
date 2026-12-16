"""Bounded interruption probes on the real peer image and disposable mounts."""
from concurrent.futures import ThreadPoolExecutor
import subprocess
import time
from uuid import uuid4

from inputs import IMAGE, require

STAGES = ("setup", "runtime", "teardown")
PROBE = """
from pathlib import Path
import os
import socket
import sys
import time
import fixture
stage = sys.argv[2]
if stage == "setup":
    fixture.sp.run([sys.executable, "-IB", "/tmp/source/retention.py"], check=True)
else:
    fixture.start_db()
for name in ["/tmp", "sites", "logs"]:
    folder = Path(name).resolve()
    fixture.check(any(row.split()[1:3] == [str(folder), "tmpfs"]
                      for row in Path("/proc/mounts").read_text().splitlines()))
    (folder/"sentinel").write_bytes(os.urandom(32))
if stage != "setup":
    server = socket.socket()
    server.bind(("127.0.0.1", 17900))
    server.listen()
    if stage == "teardown":
        server.close()
        Path("logs/sentinel").unlink()
fixture.reply(stage)
time.sleep(70)
"""


def interruption(stage, *, status, observed, elapsed):
    require(stage in STAGES and status == 137 and 15 <= elapsed < 55)
    require(observed == ('"'+stage+'"\n').encode())


def verify(launcher, web, gate):
    from base64 import b64encode
    import json
    files = {"probe.py": b64encode(PROBE.encode()).decode(), "retention.py": gate,
             "fixture.py": launcher.upload([launcher.HERE/"site.py"])["site.py"]}
    script = launcher.BOOT

    def probe(stage):
        name = "ohh-010-interrupt-"+uuid4().hex
        then = time.monotonic()
        try:
            proc = subprocess.run([*web, "--name", name, "--label", "ohh.007="+name, "-i",
                                   IMAGE, "timeout", "-s", "KILL", "15", "env/bin/python",
                                   "-IBu", "-c", script, "probe.py", stage],
                                  input=json.dumps(files).encode()+b"\n", stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL, timeout=58)
            interruption(stage, status=proc.returncode, observed=proc.stdout,
                         elapsed=time.monotonic()-then)
        finally:
            launcher.removed(name)

    with ThreadPoolExecutor(max_workers=len(STAGES)) as workers:
        list(workers.map(probe, STAGES))
