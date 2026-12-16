"""Run one pinned site beside the independent Rust observer on private loopback."""
import base64
import json
from pathlib import Path
import re
import selectors
import os
import secrets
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
          "modules.txt", "exchange_admin/__init__.py", "session.py",
          "screen.py", "screen.html", "screen.js", "screen.css")]
CONTROLLER_SCRIPT = "controller.py"
SITE_SCRIPT = "site.py"
INSPECTION_SCRIPT = "inspection.py"
FILES = [HERE / n for n in ("scenarios.py", CONTROLLER_SCRIPT, SITE_SCRIPT, INSPECTION_SCRIPT)] + CLIENT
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


CASES = {
    "test_ambiguous_and_unauthenticated",
    "test_approval",
    "test_audit",
    "test_binding_loss",
    "test_disabled",
    "test_exhausted",
    "test_expiry",
    "test_logins_are_independent",
    "test_logout",
    "test_outage",
    "test_retired",
    "test_retry",
    "test_review",
    "test_revoked",
    "test_two_tenants",
    "test_uncertain",
}


def complete(names):
    return len(names) == len(CASES) and set(names) == CASES


def passwords(users):
    if "Administrator" in users:
        raise ValueError("setup identity must never be mapped")
    return {user: secrets.token_urlsafe(24) + "a1!" for user in [*users, "Administrator"]}


def wait(stream, event, deadline):
    with selectors.DefaultSelector() as selector:
        selector.register(stream, event)
        if not selector.select(max(0, deadline-time.monotonic())):
            raise RuntimeError("runtime deadline")


def receive(proc, limit=150):
    deadline = time.monotonic() + limit
    frame = bytearray()
    while len(frame) < 65536:
        wait(proc.stdout, selectors.EVENT_READ, deadline)
        data = os.read(proc.stdout.fileno(), 65536-len(frame))
        if not data:
            raise RuntimeError("runtime stopped")
        frame.extend(data)
        if frame.endswith(b"\n"):
            return json.loads(frame)
    raise RuntimeError("oversized receipt")


def send(proc, data):
    payload = memoryview(json.dumps(data).encode() + b"\n")
    deadline = time.monotonic()+15
    fd = proc.stdin.fileno()
    os.set_blocking(fd, False)
    while payload:
        wait(proc.stdin, selectors.EVENT_WRITE, deadline)
        try:
            count = os.write(fd, payload)
        except BlockingIOError:
            continue
        if count <= 0:
            raise RuntimeError("control pipe")
        payload = payload[count:]


def finish_client(proc):
    if proc is None:
        return
    proc.stdin.close()
    try:
        proc.wait(timeout=12)
    except sp.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)
        raise


def finish_runtime(name, proc):
    try:
        removed(name)
        return
    except RuntimeError:
        if proc is None:
            raise
    # The daemon can finish removal between checks. Only force our own container.
    if listed(name):
        ids = output("docker", "ps", "-aq", "--no-trunc", "--filter",
                     "name=^/" + name + "$", "--filter", "label=ohh.007=" + name)
        if re.fullmatch("[0-9a-f]{64}", ids):
            output("docker", "rm", "-f", ids)
            removed(name)
            raise RuntimeError("forced cleanup")
    removed(name)


def cleanup(pairs):
    failed = False
    for name, proc in pairs:
        try:
            finish_client(proc)
        except (OSError, sp.SubprocessError):
            failed = True
        try:
            finish_runtime(name, proc)
        except (RuntimeError, OSError, sp.SubprocessError):
            failed = True
    if failed:
        raise RuntimeError("incomplete paired cleanup")


def launch(args, image, name, interpreter, files, script):
    proc = sp.Popen([*args, "--name", name, "--label", "ohh.007="+name, "-i", image, "timeout", "-s", "KILL", "600",
                     interpreter, "-IBu", "-c", BOOT, script], stdin=sp.PIPE,
                    stdout=sp.PIPE, stderr=sp.DEVNULL, bufsize=0)
    try:
        send(proc, files)
        return proc
    except BaseException:
        cleanup([(name, proc)])
        raise


def report_case(request):
    if request["case"] not in CASES:
        raise RuntimeError("unknown scenario")
    print(request["case"], "passed" if request["ok"] else "failed", flush=True)
    if not request["ok"]:
        diagnostic(request.get("where"))


def run_cases(hub, app):
    receipt = receive(app, 240)
    if receipt != "installed":
        diagnostic(receipt)
        raise RuntimeError("installation")
    print("Installed Frappe and exchange_admin on isolated synthetic site", flush=True)
    send(hub, "installed")
    while True:
        request = receive(hub)
        if "case" in request:
            report_case(request)
            send(hub, "received")
            continue
        if "results" in request:
            return request["results"]
        if request.get("action") == "reset":
            request["passwords"] = passwords(request["users"])
        send(app, request)
        reply = receive(app)
        if reply != "ok":
            diagnostic(reply)
            raise RuntimeError("site control")
        send(hub, request.get("passwords", "ok"))


def main():
    if sys.argv[1:]:
        raise SystemExit("no external inputs")
    files = upload(CLIENT + [HERE / SITE_SCRIPT, HERE / INSPECTION_SCRIPT])
    files["retention.py"] = base64.b64encode(gate().encode()).decode()
    tests = upload([HERE / CONTROLLER_SCRIPT, HERE / "scenarios.py", HERE / INSPECTION_SCRIPT])
    sys.path.insert(0, str(ROOT / "ci"))
    import delivery
    image = delivery.build("exchange")
    delivery.preflight(image)
    preflight()
    name = "ohh-007-" + uuid.uuid4().hex
    web = name + "-web"
    hub = app = None
    try:
        hub = launch(HUB, image, name, "python3", tests, CONTROLLER_SCRIPT)
        if receive(hub) != "ready":
            raise RuntimeError("observer")
        cid = output("docker", "inspect", "-f", "{{.Id}}", name)
        if not re.fullmatch("[0-9a-f]{64}", cid):
            raise RuntimeError("unexpected controller")
        app = launch([*WEB, "--network=container:" + cid], IMAGE, web,
                     "env/bin/python", files, SITE_SCRIPT)
        result = run_cases(hub, app)
    finally:
        cleanup([(web, app), (name, hub)])
    if not result or not app or app.returncode or hub.returncode:
        raise RuntimeError("incomplete run")
    for failure in result["failed"]:
        diagnostic(failure)
    print("Installed cases", int(result["count"]), "failed", len(result["failed"]), flush=True)
    if result["failed"] or result["count"] != len(CASES) or not complete(result["passed"]):
        raise SystemExit(1)


def diagnostic(data):
    if isinstance(data, str) and re.fullmatch(r"[A-Za-z_.@0-9: ]{1,480}", data):
        print(data, flush=True)


if __name__ == "__main__":
    main()
