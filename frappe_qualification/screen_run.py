"""Offline three-process screen qualification. No site or credential arguments."""
import base64
import io
import tarfile
from contextlib import contextmanager
from hashlib import sha256
import json
from pathlib import Path
import re
import os
import selectors
import time
import subprocess as sp
import sys
import tempfile
import uuid

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import run

IMAGE = "sha256:02bbb2155cd7109e3e9c741941097ed1608cf8b6fa44ee2595896da2bdc1f471"
CACHE = Path.home() / ".cache/openhealthhub-008"
DIGESTS = {
    "driver": "257b0e29fb807039d3d67fe7c9188a2b9696403c57821b10cb6c8d635e39789a",
    "policy": "cc3e61cabda6bbc1e53e54d27ba4d55a9d3be829b6dd1a596f4a7b31b1cc7849",
    "derived": "8c2830720316af9db07c4564a5665dd761947c0d6dd17953e68faf1366491762",
}
CASES = {"test_role_and_session", "test_session_retirement", "test_approval", "test_stale",
         "test_retry_and_pause", "test_exhausted", "test_outage", "test_ambiguous",
         "test_cross_tenant", "test_audit", "test_full_width"}


def complete(result):
    return (result["count"] == len(CASES) == len(result["passed"])
            and set(result["passed"]) == CASES and not result["failed"])


def verified(key, data):
    if sha256(data).hexdigest() != DIGESTS[key]:
        raise ValueError("unverified browser input")
    return data


def source(key, name):
    p = CACHE / name
    if p.is_symlink() or CACHE.is_symlink() or not p.is_file():
        raise ValueError("missing local input")
    limit = {"driver": 3070084, "policy": 12997}[key]
    with p.open("rb") as source_file:
        raw = source_file.read(limit + 1)
    if len(raw) != limit:
        raise ValueError("incorrect browser input size")
    return verified(key, raw)


def inputs(profile):
    driver = source("driver", "playwright-core-1.62.0.tgz")
    policy = json.loads(source("policy", "seccomp_profile.json"))
    # Only the nested user namespace can have chroot authority.
    # The outer container still drops every capability.
    rule, = [r for r in policy["syscalls"] if r["names"] == ["chroot"]]
    rule["includes"] = {}
    encoded = json.dumps(policy, sort_keys=True, separators=(",", ":")).encode()
    profile.write_bytes(verified("derived", encoded))
    return driver


def sandboxed(parent, children):
    def safe(row):
        return row["uid"] > 0 and not row["caps"] and row["nnp"] == 1 and row["mode"] == 2
    return bool(children) and safe(parent) and all(
        safe(row) and row["depth"] > parent["depth"] and row["filters"] > parent["filters"]
        for row in children)


# Read kernel state outside the browser driver. Chromium rewrites child argv.
PROCESSES = """
from pathlib import Path
import json
rows = []
for p in Path('/proc').glob('[0-9]*'):
    try:
        if (p/'comm').read_text().strip() != 'chrome':
            continue
        flags = (p/'cmdline').read_bytes().replace(bytes([0]),b' ').split()
        data = dict(line.split(':', 1) for line in (p/'status').read_text().splitlines())
        if data['State'].split()[0] == 'Z':
            continue
        if not flags or b'--no-sandbox' in flags:
            raise ValueError('unverified browser')
    except (FileNotFoundError, ProcessLookupError):
        continue
    role = next((x.split(b'=')[1].decode() for x in flags if x.startswith(b'--type=')), 'parent')
    rows.append(dict(role=role, uid=min(map(int,data['Uid'].split())), caps=int(data['CapEff'],16),
                     nnp=int(data['NoNewPrivs']), mode=int(data['Seccomp']),
                     depth=len(data['NSpid'].split()), filters=int(data['Seccomp_filters'])))
print(json.dumps(rows))
"""


def observe(name):
    rows = json.loads(run.output("docker", "exec", name, "python3", "-IB", "-c", PROCESSES))
    parent, = [r for r in rows if r["role"] == "parent"]
    if not sandboxed(parent, [r for r in rows if r["role"] == "renderer"]):
        raise RuntimeError("renderer containment unverified")


def browser_args(cid, profile):
    network = "--network=container:" + cid if cid else "--network=none"
    return [*run.COMMON, network, "--user=1000:1000",
            "--security-opt", "seccomp=" + str(profile), "--memory=2g", "--memory-swap=2g",
            "--shm-size=384m", "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=768m,mode=1777",
            "-e", "HOME=/tmp", "-e", "XDG_CACHE_HOME=/tmp/cache", "--workdir=/tmp"]


@contextmanager
def runtimes(name):
    active = dict.fromkeys([name, name + "-web", name + "-browser"])
    try:
        yield active
    finally:
        run.cleanup(list(reversed(active.items())))


PRIVATE_STAGE = """
import sys, os, io, tarfile, tempfile
from pathlib import Path
os.umask(0o077)
os.chdir(tempfile.mkdtemp(prefix='screen-'))
os.environ['HOME'] = os.getcwd()
os.environ['XDG_CACHE_HOME'] = str(Path.cwd() / 'cache')
payload = sys.stdin.buffer
"""

BOOT = PRIVATE_STAGE + """
with tarfile.open(fileobj=io.BytesIO(payload.read(3070084)),mode='r:gz') as tar:
    tar.extractall(filter='data')
Path('browser.js').write_bytes(payload.read(int(os.environ['SCRIPT_SIZE'])))
os.execlp('node','node','browser.js')
"""

INTERACTION_BOOT = PRIVATE_STAGE + """
with tarfile.open(fileobj=payload,mode='r|') as tar:
    tar.extractall(filter='data')
with tarfile.open('driver.tgz',mode='r:gz') as tar:
    tar.extractall(filter='data')
os.execlp('node','node','test_interaction.js')
"""


def write_input(proc, data, timeout=20):
    deadline = time.monotonic() + timeout
    fd = proc.stdin.fileno()
    os.set_blocking(fd, False)
    pending = memoryview(data)
    while pending:
        run.wait(proc.stdin, selectors.EVENT_WRITE, deadline)
        try:
            size = os.write(fd, pending)
        except BlockingIOError:
            continue
        if size <= 0:
            raise RuntimeError("incomplete browser input")
        pending = pending[size:]


def read_greeting(stream, deadline):
    line = bytearray()
    while len(line) < 256:
        run.wait(stream, selectors.EVENT_READ, deadline)
        data = os.read(stream.fileno(), 1)
        if not data:
            raise RuntimeError("browser stopped")
        if data == b"\n":
            return bytes(line)
        line.extend(data)
    raise RuntimeError("oversized browser greeting")


def handshake(proc, timeout=50):
    deadline = time.monotonic() + timeout
    for prefix in (b"Loopback verified", b"Fresh trust rejects prior signature.", b'"sandbox"'):
        line = read_greeting(proc.stdout, deadline)
        if not line.startswith(prefix):
            raise RuntimeError("invalid browser startup")
        if prefix.startswith(b"Fresh") and not line.endswith(b"boundaries verified."):
            raise RuntimeError("browser preflight")
    if line != b'"sandbox"':
        raise RuntimeError("missing sandbox")


def browser_files():
    def read(name):
        path = HERE / name
        if path.resolve() != path or not path.is_file():
            raise ValueError("unexpected browser source")
        return path.read_bytes()
    return read("screen_cases.py"), read("browser.js")


def browser(active, name, cid, driver, profile, script):
    args = browser_args(cid, profile)
    proc = active[name] = sp.Popen([*args, "--name", name, "--label", "ohh.007="+name,
        "-e", "SCRIPT_SIZE="+str(len(script)), "-i", IMAGE, "timeout", "-s", "KILL", "600",
        "python3", "-IBu", "-c", run.gate() + "\n" + BOOT],
        stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.DEVNULL, bufsize=0)
    write_input(proc, driver + script)
    handshake(proc)
    observe(name)
    return proc


def interactions(driver, profile):
    """Fast failure-path checks only. The installed observer runs separately."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as archive:
        item = tarfile.TarInfo("driver.tgz")
        item.size = len(driver)
        archive.addfile(item, io.BytesIO(driver))
        for path in [HERE / "test_interaction.js", HERE / "browser.js", *[run.APP / ("screen." + ext)
                                                   for ext in ("html", "js", "css")]]:
            if not path.is_file() or path.resolve() != path:
                raise ValueError("unexpected interaction source")
            archive.add(path, arcname=path.name)
    args = browser_args(None, profile)
    sp.run([*args, "-i", IMAGE, "timeout", "-s", "KILL", "75",
            "python3", "-IBu", "-c", INTERACTION_BOOT],
           input=buf.getvalue(), timeout=90, check=True)


def report(request, passed):
    case = request["case"]
    if case not in CASES or case in passed:
        raise RuntimeError("invalid receipt")
    print(case, "passed" if request["ok"] else "failed", flush=True)
    if request["ok"]:
        passed.append(case)
    else:
        run.diagnostic(request.get("where"))


def browser_request(driver, request, name):
    run.send(driver, request)
    reply = run.receive(driver, 45)
    if "failure" in reply:
        print("Browser assertion line", int(reply["failure"]), "status", int(reply["status"]), flush=True)
    if request["browser"] == "login" and "ok" in reply:
        observe(name)
    return reply.get("ok", reply)


def relay(hub, site, driver, name):
    if run.receive(site, 240) != "installed":
        raise RuntimeError("site installation")
    print("Installed Frappe with independent sandboxed browser", flush=True)
    run.send(hub, "installed")
    passed = []
    while True:
        request = run.receive(hub)
        if "results" in request:
            break
        if "case" in request:
            report(request, passed)
            run.send(hub, "received")
        elif "browser" in request:
            run.send(hub, browser_request(driver, request, name))
        else:
            site_request(site, hub, request)
    observe(name)
    if browser_request(driver, {"browser": "reset"}, name) != {}:
        raise RuntimeError("final browser inspection failed")
    result = request["results"]
    if result["passed"] != passed or not complete(result):
        raise RuntimeError("incomplete browser acceptance")


def site_request(site, hub, request):
    if request.get("action") == "reset":
        request["passwords"] = run.passwords(request["users"])
    run.send(site, request)
    response = run.receive(site)
    if response != "ok":
        run.diagnostic(response)
        raise RuntimeError("site control failed")
    run.send(hub, request.get("passwords", "ok"))


def main():
    if sys.argv[1:] == ["--interactions"]:
        with tempfile.TemporaryDirectory() as tmp:
            profile = Path(tmp) / "seccomp.json"
            interactions(inputs(profile), profile)
        return
    if sys.argv[1:]:
        raise SystemExit("no external inputs")
    name = "ohh-008-" + uuid.uuid4().hex
    sys.path.insert(0, str(run.ROOT / "ci"))
    import delivery
    with tempfile.TemporaryDirectory() as tmp, runtimes(name) as active:
        profile = Path(tmp) / "seccomp.json"
        observer, program = browser_files()
        driver = inputs(profile)
        image = delivery.build("exchange")
        delivery.preflight(image)
        run.preflight()
        script = "screen_cases.py"
        tests = run.upload([HERE / n for n in ("controller.py", "scenarios.py", "inspection.py")])
        tests[script] = base64.b64encode(observer).decode()
        hub = active[name] = run.launch(run.HUB, image, name, "python3", tests, script)
        if run.receive(hub) != "ready":
            raise RuntimeError("observer")
        cid = run.output("docker", "inspect", "-f", "{{.Id}}", name)
        if not re.fullmatch("[0-9a-f]{64}", cid):
            raise RuntimeError("invalid network owner")
        files = run.upload(run.CLIENT + [HERE / "site.py", HERE / "inspection.py"])
        files["retention.py"] = base64.b64encode(run.gate().encode()).decode()
        web = name + "-web"
        site = active[web] = run.launch([*run.WEB, "--network=container:"+cid],
            run.IMAGE, web, "env/bin/python", files, "site.py")
        client = browser(active, name + "-browser", cid, driver, profile, program)
        relay(hub, site, client, name + "-browser")
    if any(proc.returncode for proc in active.values()):
        raise RuntimeError("unclean runtime exit")
    print("Installed screen cases", len(CASES), "failed 0. All three runtimes removed.")


if __name__ == "__main__":
    main()
