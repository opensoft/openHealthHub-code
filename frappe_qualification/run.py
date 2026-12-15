"""Run one pinned site beside the independent Rust observer on private loopback."""
import base64
import json
from pathlib import Path
import re
import selectors
import subprocess as sp
import sys
import time
import uuid

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
APP = ROOT / "exchange_admin/exchange_admin"
IMAGE = "sha256:70f4af2fbc88f86ea40b1e984c5685a709fe62e06b793f1f688846ae226ef711"
COMMON = ["docker", "run", "--rm", "--pull=never", "--init=false", "--read-only",
          "--cap-drop=ALL", "--security-opt=no-new-privileges", "--ulimit", "core=0",
          "--log-driver=none", "--pids-limit=256"]
HUB = COMMON + ["--network=none", "--memory=768m", "--memory-swap=768m", "--tmpfs",
                "/tmp:rw,noexec,nosuid,nodev,size=384m,mode=1777"]
WEB = COMMON + ["--memory=3g", "--memory-swap=3g", "--tmpfs",
                "/tmp:rw,nosuid,nodev,noexec,size=2048m,mode=1777"]
for part in ("sites", "logs"):
    WEB.extend(["--tmpfs", "/home/frappe/frappe-bench/" + part +
                ":rw,nosuid,nodev,noexec,size=96m,uid=1000,gid=1000,mode=700"])

# Only fixed, reviewed sources. No mounts, Git metadata, site or operator inputs.
CLIENT = [APP / name for name in ("__init__.py", "api.py", "broker.py", "hooks.py",
          "modules.txt", "exchange_admin/__init__.py", "session.py")]
FILES = [HERE / n for n in ("scenarios.py", "controller.py", "site.py")] + CLIENT
BOOT = """
import sys, os, json, base64, runpy
from pathlib import Path
os.umask(0o077)
for n, b in json.loads(sys.stdin.readline()).items():
    p=Path('/tmp/source') / n
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(base64.b64decode(b))
sys.path[:0]=['/tmp/source','/tests']
runpy.run_path('/tmp/source/'+sys.argv[1],run_name='__main__')
"""


def upload(paths):
    result = {}
    for path in paths:
        if path not in FILES or path.resolve() != path or not path.is_file():
            raise ValueError("unapproved input")
        key = str(path.relative_to(APP.parent)) if path in CLIENT else path.name
        result[key] = base64.b64encode(path.read_bytes()).decode()
    return result


def output(*args):
    return sp.check_output(args, timeout=90, stderr=sp.DEVNULL).decode().strip()


def listed(name):
    return bool(output("docker", "ps", "-aq", "--filter", "name=^/" + name + "$"))


def removed(name):
    for _ in range(15):
        if not listed(name):
            return
        time.sleep(.3)
    raise RuntimeError("runtime survived cleanup")


def expiry(status, message, elapsed):
    if status != 137 or b"Watchdog armed with disposable canaries" not in message or not 5 <= elapsed < 40:
        raise RuntimeError("unverified expiry")


def gate():
    probe = (ROOT / "ci/preflight.py").read_text()
    text = (ROOT / "ci/retention.py").read_text()
    return text.replace('runpy.run_path("/preflight.py")', "exec(" + repr(probe) + ")")


def preflight():
    for abandon in (True, False):
        name = "ohh-007-" + uuid.uuid4().hex
        args = ["abandon"] if abandon else []
        then = time.monotonic()
        proc = sp.run([*WEB, "--network=none", "--name", name, "-i", IMAGE,
                       "timeout", "-s", "KILL", "5" if abandon else "30",
                       "env/bin/python", "-IB", "-", *args], input=gate().encode(),
                      capture_output=True, timeout=50)
        if abandon:
            expiry(proc.returncode, proc.stdout, time.monotonic()-then)
        elif proc.returncode or b"boundaries verified" not in proc.stdout:
            raise RuntimeError("normal preflight")
        removed(name)


def receive(proc, limit=90):
    with selectors.DefaultSelector() as selector:
        selector.register(proc.stdout, selectors.EVENT_READ)
        if not selector.select(limit):
            raise RuntimeError("runtime deadline")
    line = proc.stdout.readline(65536)
    if not line:
        raise RuntimeError("runtime stopped")
    return json.loads(line)


def send(proc, data):
    proc.stdin.write(json.dumps(data).encode() + b"\n")
    proc.stdin.flush()


def launch(args, image, name, interpreter, files, script):
    proc = sp.Popen([*args, "--name", name, "-i", image, "timeout", "-s", "KILL", "600",
                     interpreter, "-IBu", "-c", BOOT, script], stdin=sp.PIPE,
                    stdout=sp.PIPE, stderr=sp.DEVNULL, bufsize=0)
    send(proc, files)
    return proc


def main():
    if sys.argv[1:]:
        raise SystemExit("no external inputs")
    files = upload([p for p in CLIENT if p.exists()] + [HERE / "site.py"])
    files["retention.py"] = base64.b64encode(gate().encode()).decode()
    tests = upload([HERE / "controller.py", HERE / "scenarios.py"])
    sys.path.insert(0, str(ROOT / "ci"))
    import delivery
    image = delivery.build("exchange")
    delivery.preflight(image)
    preflight()
    name = "ohh-007-" + uuid.uuid4().hex
    web = name + "-web"
    hub = app = None
    result = None
    try:
        hub = launch(HUB, image, name, "python3", tests, "controller.py")
        if receive(hub) != "ready":
            raise RuntimeError("observer")
        cid = output("docker", "inspect", "-f", "{{.Id}}", name)
        if not re.fullmatch("[0-9a-f]{64}", cid):
            raise RuntimeError("unexpected controller")
        app = launch([*WEB, "--network=container:" + cid], IMAGE, web,
                     "env/bin/python", files, "site.py")
        receipt = receive(app, 240)
        if receipt != "installed":
            diagnostic(receipt)
            raise RuntimeError("installation")
        print("Installed Frappe and exchange_admin on isolated synthetic site", flush=True)
        send(hub, "installed")
        while True:
            request = receive(hub)
            if "results" in request:
                result = request["results"]
                break
            send(app, request)
            reply = receive(app)
            if reply != "ok":
                diagnostic(reply)
                raise RuntimeError("site control")
            send(hub, "ok")
    finally:
        for proc in (app, hub):
            if proc:
                proc.stdin.close()
                try:
                    proc.wait(timeout=12)
                except sp.TimeoutExpired:
                    proc.kill()
                    proc.wait()
        removed(web)
        removed(name)
    if not result or not app or app.returncode or hub.returncode:
        raise RuntimeError("incomplete run")
    for failure in result["failed"]:
        diagnostic(failure)
    print("Installed cases", int(result["count"]), "failed", len(result["failed"]), flush=True)
    if result["failed"] or result["count"] < 13:
        raise SystemExit(1)


def diagnostic(data):
    if isinstance(data, str) and re.fullmatch(r"[A-Za-z_.@0-9: ]{1,480}", data):
        print(data, flush=True)


if __name__ == "__main__":
    main()
