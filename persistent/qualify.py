"""Repeat local 015 succession checks from the clean, selected triad."""
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from uuid import uuid4

HERE = Path(__file__).resolve().parent
CODE = HERE.parent
sys.path[:0] = [str(CODE / "distribution"), str(CODE)]
import build_release
import sandbox
import seal
import service
from installed import run as sites
from persistent.peer_case import Peers

NATIVE = ("test_native_commit_and_fresh_review", "test_native_lost_reply",
          "test_native_revoke_during_prepare")
GROUPS = {"controls": 29, "fast": 17, "deadline": 1, "retry": 1}
BRANCH = "015-persistent-deployment-profile"


def check_result(group, counts):
    expected = 1 if group in NATIVE else GROUPS.get(group)
    if (not expected or counts != [expected, 0, 0, 0]
            or any(type(number) is not int for number in counts)):
        raise ValueError("incomplete group")


def check_cases(cases):
    if sorted(cases) != sorted(NATIVE):
        raise ValueError("incomplete installed coverage")


def compile_writer(head):
    # Reuse the verified 012 offline build stage without modifying its
    # frozen release command or adding a dependency to either crate.
    compiler = build_release.read(head, "distribution/compiler.py").decode()
    program = f"scope = dict(__name__='builder')\nexec({compiler!r}, scope)\n" + """
import os, subprocess, sys
os.umask(0o077)
scope["stage"]()
scope["licenses"]()
env = dict(os.environ, CARGO_HOME=str(scope["CARGO"]), CARGO_NET_OFFLINE="true",
           CARGO_INCREMENTAL="0", CARGO_PROFILE_DEV_DEBUG="0", SOURCE_DATE_EPOCH="0",
           RUSTFLAGS="--remap-path-prefix=/tmp/work=/build")
subprocess.run(["cargo", "build", "--locked", "--offline", "-j", "4", "--bin", "persistent"],
               cwd=scope["RUST"], env=env, check=True, timeout=360)
sys.stdout.buffer.write((scope["RUST"]/"target/debug/persistent").read_bytes())
"""
    data = sandbox.private_job("build", program.encode(), build_release.compiler_inputs(head))
    sites.require(data.startswith(b"\x7fELF"))
    return data


def package(head, binary):
    files = {"persistent": binary, "probe.py": build_release.read(head, "recovery/probe.py")}
    sources = ("synthetic.py", "profile.py", "custody.py", "operator.md", "exchange.py",
               "test_profile.py", "test_custody.py", "test_exchange.py", "native_case.py")
    for name in ("distribution/seal.py", "durable-delivery/Cargo.lock", "operations/intake.py",
                 *("persistent/" + path for path in sources)):
        files["code/" + name] = build_release.read(head, name)
    for path, expected in (("upstreams.lock.json", seal.INPUTS["upstreams"]),
                           ("v1/openchart-mapping.json", seal.CONTRACTS["mapping_pin"])):
        target = CODE.parent / "spec/contracts" / path
        sites.require(target.resolve() == target)
        data = target.read_bytes()
        sites.require(sha256(data).hexdigest() == expected)
        files["spec/contracts/" + path] = data
    return seal.archive(files)


def target_code():
    tools = {key: str(path) for key, path in service.TOOLS.items()}
    return f"""
import contextlib, hashlib, io, subprocess
from pathlib import Path
with contextlib.redirect_stdout(io.StringIO()) as report:
    exec({sites.launcher.gate()!r})
if 'boundaries verified' not in report.getvalue():
    raise ValueError("target probe")
inventory = {{k: hashlib.sha256(Path(v).read_bytes()).hexdigest() for k,v in {tools!r}.items()}}
inventory["packages"] = hashlib.sha256(subprocess.check_output(["dpkg-query", "-W"])).hexdigest()
if inventory != {service.DEPENDENCIES!r}:
    raise ValueError("target inventory")
"""


def command(tag, seconds, script):
    return [*sandbox.profile("target"), "--name", tag, "--label", "ohh.007="+tag, "-i",
            sandbox.image("target"), "timeout", "-s", "KILL", str(seconds), "env",
            "-u", "GPG_KEY", "python3", "-IBu", "-c", script]


def preflight():
    for abandon in (False, True):
        name = "ohh-015-probe-" + uuid4().hex
        probe = target_code() + "print('ready', flush=True)\n"
        if abandon:
            probe += "import time; time.sleep(40)"
        result = subprocess.run(command(name, 7 if abandon else 24, probe), timeout=40,
                                capture_output=True, input=b"")
        sites.launcher.removed(name)
        sites.require(result.returncode == (137 if abandon else 0) and result.stdout == b"ready\n")


def exercise(test, payload, peers=None):
    name = "ohh-015-writer-" + uuid4().hex
    script = target_code() + (HERE / "target_case.py").read_text()
    script += f"\nexercise({test!r},{len(payload)},{sha256(payload).hexdigest()!r})"
    with sites.pool() as active:
        proc = active[name] = subprocess.Popen(command(name, 350, script), bufsize=0,
                                              stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                              stderr=subprocess.DEVNULL)
        view = memoryview(payload)
        while view:
            count = proc.stdin.write(view)
            sites.require(count and count > 0)
            view = view[count:]
        while True:
            result = sites.launcher.receive(proc, 320 if test == "deadline" else 195)
            if "failed" in result:
                print(result["failed"], result["at"], flush=True)
                raise ValueError("target failure")
            if "counts" in result:
                sites.require(result["group"] == test and proc.wait(timeout=10) == 0)
                check_result(test, result["counts"])
                break
            sites.require(peers is not None)
            sites.launcher.send(proc, peers.handle(**result))
    print(test, "passed", result["counts"][0], flush=True)


def installed(test, payload, packages):
    with sites.pool() as active:
        group, bindings = sites.install(active, "ohh-015-" + uuid4().hex, packages, supervise=True)
        exercise(test, payload, Peers(group, bindings))
    return test


def main(source):
    sites.require(Path.cwd().resolve() == CODE.parent)
    for root in (CODE.parent, CODE, CODE.parent / "spec"):
        selected = subprocess.check_output(["git", "--no-optional-locks", "-C", root,
                                            "branch", "--show-current"], text=True)
        sites.require(selected.strip() == BRANCH)
    head = build_release.revision()
    packages = sites.inputs(source)
    preflight()
    sites.verify_abandonment(sites.launcher, sites.WEB, sites.GATE)
    binary = compile_writer(head)
    sites.require(binary == compile_writer(head))
    print("Repeated offline writer SHA-256", sha256(binary).hexdigest(), flush=True)
    payload = package(head, binary)
    # The timed groups have independent namespaces, databases, clocks,
    # signing material and watchdogs. Serialize all installed comparisons.
    with ThreadPoolExecutor(max_workers=3) as pool:
        runs = [pool.submit(exercise, name, payload) for name in GROUPS]
        check_cases([installed(case, payload, packages) for case in NATIVE])
        for run in runs:
            run.result()
    sites.require(build_release.revision() == head)
    print("48 isolated checks and three installed drills verified")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("Pass only the verified bare peer directory")
    main(Path(sys.argv[1]).absolute())
