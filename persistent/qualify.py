"""Repeat local 015 succession checks from the clean, selected triad."""
import ast
from base64 import b64encode
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, ExitStack
from unittest.mock import patch
from hashlib import sha256
import json
import re
from pathlib import Path
import subprocess
import sys
import time
import tarfile
from threading import Lock
from io import BytesIO
from uuid import uuid4

HERE = Path(__file__).resolve().parent
CODE = HERE.parent
sys.path[:0] = [str(CODE / "distribution"), str(CODE)]
import build_release
import sandbox
import seal
import service
from installed import run as sites
from persistent.peer_case import MEASURED, Peers, verify_fence
from persistent.history import History
from persistent.enrollment import Enrollment, observe, remember
from persistent.standby import Failover, verify_status
from persistent.recovery import Handover, MARKERS, check_private, observe_round, sealed_journal
from persistent.exchange import now, controls, profile, ENROLL
from persistent.synthetic import Signer
from persistent.qualification import Plan, Roster, boot_limit, elapsed as observed_ms, full_day, plan, utc_ms
from persistent.guardian import Guardian
from persistent.measurement import (Measurement, Rehearsal, capacity, check_live, collect,
                                    live_sites, rehearse, run_tasks, supervised_io)
from persistent.endurance import PulseTrain, interval_row
from persistent.retention import disposal

NATIVE = ("test_native_commit_and_fresh_review", "test_native_lost_reply",
          "test_native_revoke_during_prepare", "test_native_recovered_reply",
          "test_native_explicit_retry", "test_native_cold_restore", "test_native_failover",
          "test_native_historical_withdrawal")
INSTALLED = (*NATIVE, MEASURED, "test_native_trial")
GROUPS = {"controls": 34, "evidence": 51, "fast": 41, "stop": 1, "deadline": 1, "retry": 1,
          "trial_signer": 8}
BRANCH = "015-persistent-deployment-profile"


TIMED = {"test_real_escalation_and_independent_stop": "stop",
         "test_real_deadline_cannot_be_renewed_by_restart": "deadline",
         "test_explicit_absence_backoff_and_three_attempts": "retry"}


def successes(expected, ids, exceptional):
    if (type(exceptional) is not int or exceptional != 0 or type(ids) is not list
            or not expected or any(type(name) is not str for name in ids)
            or len(set(expected)) != len(expected) or sorted(expected) != sorted(ids)):
        raise ValueError("incomplete group")


def verify_completion(test, completed):
    if test not in INSTALLED or completed != test:
        raise ValueError("incomplete installed coverage")


def diagnostic(frame):
    # Never print untrusted names, exception messages, payloads or stack frames.
    raise ValueError("target failure")


def target_program(head):
    return build_release.read(head, "persistent/target_case.py").decode()


def expected_ids(head, group):
    if group in INSTALLED:
        return ["native_case.Native." + group]
    sources = ("test_profile", "test_custody", "test_roster") if group == "controls" else ("test_exchange",)
    if group == "evidence":
        sources = ("test_readiness", "test_recovery", "test_endurance", "test_continuity")
    if group == "trial_signer":
        sources = ("test_trial_signer",)
    tests = []
    for name in sources:
        tree = ast.parse(build_release.read(head, "persistent/" + name + ".py"))
        for cls in (node for node in tree.body if isinstance(node, ast.ClassDef)):
            for method in cls.body:
                if not isinstance(method, ast.FunctionDef) or not method.name.startswith("test_"):
                    continue
                if group in ("controls", "evidence", "trial_signer") or TIMED.get(method.name, "fast") == group:
                    tests.append(f"{name}.{cls.name}.{method.name}")
    return tests


def pinned_gate(head):
    probe = build_release.read(head, "ci/preflight.py").decode()
    template = build_release.read(head, "ci/retention.py").decode()
    value = template.replace('runpy.run_path("/preflight.py")', "exec(" + repr(probe) + ")")
    sites.require(b64encode(value.encode()).decode() == sites.GATE)
    return value


@contextmanager
def fixed_uploads(head, *, history=False):
    """Use committed fixture bytes throughout the serialized peer installation."""
    def member(path):
        sites.require(path.resolve() == path and path.is_relative_to(CODE))
        data = build_release.read(head, str(path.relative_to(CODE)))
        if path == CODE / 'recovery/guarded.py':
            data += b'\n' + build_release.read(head, 'persistent/site_identity.py')
        if history and path == CODE / 'recovery/guarded.py':
            data += b'\n' + build_release.read(head, 'persistent/history_site.py')
        sites.require(0 < len(data) < 131072)
        return b64encode(data).decode()

    def upload(*names, folder=sites.HERE):
        return {name: member(folder / name) for name in names}

    def fixture(paths):
        sites.require(paths == [sites.launcher.HERE / sites.SITE])
        return {sites.SITE: member(paths[0])}

    check = sites.check_sites

    def capture(rows):
        check(rows)
        remember(rows)

    with patch.object(sites, "check_sites", capture), patch.object(sites, "upload", upload), \
            patch.object(sites.launcher, "upload", fixture):
        yield


def stop_evidence(offsets):
    # Real offsets from the first completed observation in the stalled-writer drill.
    if (type(offsets) is not list or len(offsets) != 7
            or not all(type(t) is int and 0 <= t < 350000 for t in offsets)
            or offsets != sorted(offsets) or not 30000 <= offsets[0] < 35000
            or not 35000 <= offsets[1] <= offsets[2] < 40000
            or offsets[4] - offsets[3] < 250):
        raise ValueError("incomplete stop evidence")
    return offsets


def check_result(group, counts):
    expected = 1 if group in INSTALLED else GROUPS.get(group)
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
    files = {"persistent": binary, "source-revision": head.encode(),
             "probe.py": build_release.read(head, "recovery/probe.py")}
    sources = ("synthetic.py", "profile.py", "custody.py", "operator.md", "exchange.py",
               "trial_signer.py", "test_trial_signer.py", "custodians.py",
               "test_profile.py", "test_custody.py", "test_roster.py", "test_exchange.py", "native_case.py",
               "test_endurance.py", "test_recovery.py", "test_readiness.py", "test_continuity.py",
               "readiness.py", "endurance.py", "retention.py", "recovery.py")
    for name in ("distribution/seal.py", "durable-delivery/Cargo.lock", "operations/intake.py",
                 "operations/telemetry.py", "operations/incidents.py",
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


def target_code(head):
    tools = {key: str(path) for key, path in service.TOOLS.items()}
    return f"""
import contextlib, hashlib, io, subprocess
from pathlib import Path
with contextlib.redirect_stdout(io.StringIO()) as report:
    exec({pinned_gate(head)!r})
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


def preflight(head):
    for abandon in (False, True):
        name = "ohh-015-probe-" + uuid4().hex
        probe = target_code(head) + "print('ready', flush=True)\n"
        if abandon:
            probe += "import time; time.sleep(40)"
        with sites.pool() as active:
            proc = active[name] = subprocess.Popen(command(name, 7 if abandon else 24, probe),
                                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                                   stderr=subprocess.DEVNULL)
            try:
                output, _ = proc.communicate(b"", timeout=40)
            finally:
                proc.stdout.close()
            sites.require(proc.returncode == (137 if abandon else 0) and output == b"ready\n")


def owns_marker(target, expected, key):
    """Check the exact executable and its live, unambiguous kernel-owned marker.

    Run through the host's private container control channel. The worker pipe
    is not accepted as evidence of launch. The marker contains only a public key.
    """
    check = """
from pathlib import Path
from hashlib import sha256
import os, sys
expected, key = sys.argv[1:]
markers = {}
for line in Path("/proc/net/unix").read_text().splitlines():
    fields = line.split()
    if len(fields) == 8 and fields[7].startswith("@ohh15-"):
        markers["socket:["+fields[6]+"]"] = fields[7]
owners = []
for proc in Path("/proc").iterdir():
    if not proc.name.isdecimal():
        continue
    try:
        binary = proc / "exe"
        if os.readlink(binary) != "/run/openhealthhub/persistent":
            continue
        if sha256(binary.read_bytes()).hexdigest() != expected:
            sys.exit(1)
        owned = [os.readlink(p) for p in (proc/"fd").iterdir()]
        owners.append([markers[fd] for fd in owned if fd in markers])
    except FileNotFoundError:
        continue
if owners != [["@ohh15-"+key]]:
    sys.exit(1)
"""
    result = subprocess.run(["docker", "exec", target, "python3", "-IB", "-c", check,
                             expected, key], capture_output=True, timeout=6)
    return result.returncode == 0 and not result.stdout and not result.stderr


def journal_query():
    sql = ("SELECT encode(sha256(body),'hex') FROM public.persistent WHERE id=1 "
           "AND NOT pg_try_advisory_lock(15015)")
    for marker in MARKERS:
        sql += f" AND position(decode('{marker.hex()}','hex') in body)=0"
    return sql


def inspect_journal(target, checkpoint):
    """Fresh independent PostgreSQL transaction and exclusion probe, no raw payload."""
    sql = journal_query()
    result = subprocess.run(["docker", "exec", target, "/usr/lib/postgresql/15/bin/psql",
                             "-XAtq", "-h", "/tmp/source/socket", "-d", "postgres",
                             "-v", "ON_ERROR_STOP=1", "-c", sql], capture_output=True, timeout=4)
    return (not result.stderr and result.stdout.endswith(b"\n")
            and sealed_journal(checkpoint, result.returncode, result.stdout[:-1]))


def approve_reversal(peer, state, signer):
    """Separate synthetic approver acting on the observed replacement only."""
    sites.require(isinstance(peer, Failover) and peer.duration is not None and not peer.grant
                  and not peer.approved and len(peer.workers) == 2 and state["paused"] is True
                  and state["fenced"] is False and state["generation"] == 2)
    prior = peer.saved[0]
    for key in ("reads", "settled", "attempts", "jobs", "retired", "until"):
        sites.require(state[key] == prior[key])
    sites.require(state["prior_counts"] == [prior["count"]] and state["count"] == 0)
    peer.successor = state["checkpoint"]
    sites.require(peer.ready())
    peer.grant = Handover(signer.public, peer.decision(), min(peer.window, now()+9500))
    peer.proof = signer.sign(peer.grant.request)


def confirm_target(tag, row):
    sites.require(re.fullmatch("ohh-015-writer-[0-9a-f]{32}", tag)
                  and row["Name"] == "/" + tag and row["Config"]["Labels"].get("ohh.007") == tag
                  and row["State"]["Running"] is True and row["HostConfig"]["AutoRemove"] is True
                  and row["Image"] == "sha256:" + sandbox.IMAGES["target"]
                  and re.fullmatch("[0-9a-f]{64}", row["Id"]))
    return row["Id"]


def interrupt(name, proc, peer):
    """Only interrupt the mounted, disposable test subject at the staged copy."""
    sites.require(isinstance(peer, Failover) and peer.failed_at is None and peer.point
                  and peer.fence_generation == len(peer.workers) == 1
                  and peer.current() and peer.histories() == peer.saved[1])
    row, = json.loads(subprocess.check_output(["docker", "container", "inspect", name],
                                              timeout=8, stderr=subprocess.DEVNULL))
    identity = confirm_target(name, row)
    peer.former = peer.attestor
    sites.require(peer.attest(peer.former[12:].hex()))
    verify = """
from pathlib import Path
root = Path("/run/openhealthhub")
if (root/"candidate.partial").read_bytes() != (root/"persistent").read_bytes()[:4096]:
    raise ValueError()
"""
    subprocess.run(["docker", "exec", identity, "python3", "-IB", "-c", verify],
                   capture_output=True, check=True, timeout=7)
    sites.require(proc.poll() is None)
    sites.require(peer.inspect_journal(peer.saved[0]["checkpoint"]))
    peer.outage.begin()
    peer.loss()
    subprocess.run(["docker", "kill", identity], capture_output=True, check=True, timeout=10)
    sites.require(proc.wait(timeout=8) == 137)
    sites.launcher.removed(name)
    sites.require(peer.point and peer.image.digest)
    peer.removed = True
    peer.outage.lost()


class Release:
    """Keep one independently pinned synthetic holder across a replacement."""
    def __init__(self, stack, head):
        from persistent.custodians import Custodian
        guide = sha256(build_release.read(head, "persistent/operator.md")).hexdigest()
        self.raw = profile.inventory(head, controls())
        bound = {"profile": sha256(self.raw).hexdigest(), "guide": guide}
        self.holder = Custodian(stack, "release", external=True, approval=bound)
        self.approval = profile.Approval(self.holder.public, bound["profile"], guide)
        self.signature = self.holder.sign(profile.DOMAIN+self.raw)
        self.public = dict(**bound, signer=self.holder.public.hex())

    def sign(self, message):
        if message.startswith(ENROLL):
            return self.holder.sign(message)
        sites.require(message == profile.DOMAIN+self.raw)
        return self.signature


_output_lock = Lock()


def emit_record(*values, flush=True):
    """Keep a whole record together across concurrent drills and set transitions."""
    with _output_lock:
        print(*values, flush=flush)


def enrollment_position(test, replaced, meter):
    phase = "replacement" if replaced else "original"
    if test != "test_native_trial":
        sites.require(test in NATIVE or test == MEASURED)
        sites.require(not replaced or test == "test_native_failover")
        return "native", test, phase, 0
    stage = meter.plan.kind
    index = getattr(meter, "index", 0)
    if (replaced or stage not in ("trial", "simulation") or type(index) is not int
            or not 0 <= index < (2 if stage == "trial" else 12)):
        raise ValueError("invalid set position")
    return stage, test, phase, index


def installation_observation(public, target, observed):
    """Commit to the actual release holder and measured inputs. Never export raw identities."""
    from persistent.custody import token, valid_key
    from persistent.exchange import digest
    if (not valid_key(public) or not token(target) or type(observed) is not dict
            or not {"hub","chart","practice","direct-chart","direct-practice"} <= observed.keys()
            or not all(type(row) is dict and token(row.get("trust")) for row in observed.values())):
        raise ValueError("incomplete installation observation")
    return {"release_key_sha256": sha256(public).hexdigest(), "target_sha256": target,
                "observer_sha256": digest(observed)}


def exercise(test, payload, head, peers=None, meter=None, name=None):
    name = name or "ohh-015-writer-" + uuid4().hex
    if peers is not None:
        with tarfile.open(fileobj=BytesIO(payload), mode="r:") as archive:
            binary = sha256(archive.extractfile("persistent").read()).hexdigest()
        if peers.release is None:
            peers.release = Release(peers.stack, head)
        peers.attest = lambda key: owns_marker(name, binary, key)
        peers.inspect_journal = lambda checkpoint: inspect_journal(name, checkpoint)
    enrollment = None
    expected = expected_ids(head, test)
    script = target_code(head) + target_program(head)
    script += f"\nexercise({test!r},{len(payload)},{sha256(payload).hexdigest()!r})"
    with sites.pool() as active:
        proc = active[name] = subprocess.Popen(command(name, 350, script), bufsize=0,
                                              stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                              stderr=subprocess.DEVNULL)
        if meter and meter.guard:
            meter.guard.stop.observe(False)
            sites.require(meter.live())
        view = memoryview(payload)
        while view:
            count = proc.stdin.write(view)
            sites.require(count and count > 0)
            view = view[count:]
        while True:
            result = sites.launcher.receive(proc, 325 if test in ("deadline", "fast") else 195)
            check_private(json.dumps(result, separators=(",", ":")).encode())
            if result == {"operation": "profile_approval"}:
                sites.require(peers is not None and enrollment is None)
                sites.launcher.send(proc, peers.release.public)
                continue
            if result.get("operation") == "profile_signature":
                sites.require(peers is not None and result.keys() == {"operation", "message"})
                message = bytes.fromhex(result["message"])
                if message.startswith(ENROLL):
                    body = json.loads(message[len(ENROLL):])
                    sites.require(enrollment is not None and body["binding"] == peers.bindings[0]
                                  and body["decision"] == peers.signer.public.hex()
                                  and body["writer"] == binary)
                signature = peers.release.sign(message)
                if message.startswith(ENROLL):
                    sites.require(body["scope"] == peers.release.approval.digest
                                  and seal.authentic(peers.release.approval.signer, signature, message))
                    observation = installation_observation(peers.release.approval.signer,
                                                           body["target"], enrollment.initial)
                    position = enrollment_position(test, getattr(peers, "removed", False), meter)
                    emit_record("Synthetic enrollment", *position, json.dumps(observation, sort_keys=True))
                sites.launcher.send(proc, signature.hex())
                continue
            if result == {"operation": "topology"}:
                sites.require(peers is not None and (not meter or meter.live()))
                if enrollment is None:
                    enrollment = Enrollment(lambda: observe(peers, name, "sha256:"+sandbox.IMAGES["target"]))
                sites.launcher.send(proc, enrollment.read())
                continue
            if result == {"operation": "cut"}:
                interrupt(name, proc, peers)
                return
            if result.get("operation") == "reversal":
                approve_reversal(peers, result["state"], peers.reversal_authority)
                sites.launcher.send(proc, True)
                continue
            if "failed" in result:
                diagnostic(result)
            if "counts" in result:
                sites.require(result["group"] == test and proc.wait(timeout=10) == 0)
                check_result(test, result["counts"])
                successes(expected, result["successes"], result["exceptional"])
                if test == "stop":
                    emit_record("Stop offsets ms", json.dumps(stop_evidence(result.get("stop_ms"))),
                          flush=True)
                if test in INSTALLED:
                    verify_completion(test, peers.completed)
                    if peers.duration is not None:
                        emit_record("Recovery offsets ms", test, peers.reconciled_ms,
                              peers.duration, flush=True)
                break
            sites.require(peers is not None)
            if meter and not meter.before(result):
                sites.launcher.send(proc, None)
                continue
            reply = peers.handle(**result)
            if meter:
                meter.after(result, reply)
            if meter and result["operation"] == "compare":
                meter.capture(peers, name)
            sites.launcher.send(proc, reply)
    emit_record(test, "passed", result["counts"][0], flush=True)


def control_scope(head):
    from persistent.exchange import controls, profile
    return sha256(profile.inventory(head, controls())).hexdigest()


def installed(test, payload, packages, head, live=None, guard=None):
    observed_birth = observed_ms()
    birth = now()
    label = "ohh-015-" + uuid4().hex
    writer = "ohh-015-writer-" + uuid4().hex
    if guard:
        sites.require(live and live())
        guard.stop.arm(label, writer)
    if live:
        sites.require(live() and test == MEASURED)
    history = test == 'test_native_historical_withdrawal'
    with fixed_uploads(head, history=history), ExitStack() as stack, sites.pool() as active, supervised_io(live):
        if guard:
            send = sites.launcher.send
            first = True

            def witness(proc, value):
                nonlocal first
                if first:
                    guard.stop.observe(True)
                    first = False
                sites.require(live())
                return send(proc, value)

            with patch.object(sites.launcher, "send", witness):
                group, bindings = sites.install(active, label, packages, supervise=True)
            sites.require(not first)
        else:
            group, bindings = sites.install(active, label, packages, supervise=True)
        relay = Failover if test == "test_native_failover" else Peers
        if history:
            relay = History
        extra = (control_scope(head),) if relay is Failover else ()
        peer = relay(group, bindings, stack, test, *extra)
        peer.names = live_sites(active, group)
        if relay is Failover:
            peer.reversal_authority = Signer(stack)
            exercise(test, payload, head, peer)
            sites.require(peer.removed and peer.completed is None)
        meter = Measurement(live_sites(active, group), birth, live, guard, observed_birth) if live else None
        if meter:
            peer.meter = meter
            meter.transition.observe(peer.signer)
        if guard:
            peer.window_end = boot_limit(guard.lease.until)
            peer.observation = guard.lease.writer_cutoff
        exercise(test, payload, head, peer, meter, writer)
        verify_completion(test, peer.completed)
    # A removed container may still have reported a failed peer shutdown.
    sites.require(len(active) == 7 and all(proc.returncode == 0 for proc in active.values()))
    if not meter:
        if peer.duration is not None:
            closed = now() - peer.failed_at
            sites.require(closed >= peer.duration)
            emit_record("Recovery closure ms", test, closed, flush=True)
        return test
    row = meter.close()
    return (row, meter.load.report()) if guard else row


def installation_scope(assembly, spec, code, payload, profile):
    from persistent.exchange import canonical
    return sha256(canonical(["openHealthHub/015/day/v1", assembly, spec, code,
                             sha256(payload).hexdigest(), profile])).hexdigest()


def revisions():
    sites.require(Path.cwd().resolve() == CODE.parent)
    heads = []
    for root in (CODE.parent, CODE.parent / "spec", CODE):
        def git(*args):
            return subprocess.check_output(["git", "--no-optional-locks", "-C", root, *args],
                                           text=True, timeout=5).strip()
        sites.require(git("branch", "--show-current") == BRANCH)
        sites.require(not git("status", "--porcelain", "--ignore-submodules=all"))
        heads.append(git("rev-parse", "HEAD"))
    return tuple(heads)


def day_inputs(source):
    heads = revisions()
    head = heads[-1]
    sites.require(build_release.revision() == head)
    packages = sites.inputs(source)
    preflight(head)
    sites.verify_abandonment(sites.launcher, sites.WEB, sites.GATE)
    binary = compile_writer(head)
    sites.require(binary == compile_writer(head))
    print("Repeated offline writer SHA-256", sha256(binary).hexdigest(), flush=True)
    payload = package(head, binary)
    profile_hash = control_scope(head)
    scope = installation_scope(*heads, payload, profile_hash)
    sites.require(revisions() == heads)
    print("Frozen installation", json.dumps({"heads": heads, "candidate": scope,
          "distribution": sha256(payload).hexdigest(), "profile": profile_hash,
          "binary": sha256(binary).hexdigest()}, sort_keys=True), flush=True)
    return heads, packages, payload, scope


def cohort(guard, heads, packages, payload):
    lease = guard.lease

    def live():
        # A pulse in flight cannot authorize work. Await renewal on this lease only.
        start = now()
        while not lease.closed and now()-start < 750:
            if lease.live():
                return True
            time.sleep(.01)
        return False

    sites.require(revisions() == heads and live())
    return installed(MEASURED, payload, packages, heads[-1], live, guard)


def check_day(source):
    from persistent import drill
    heads, packages, payload, scope = day_inputs(source)
    result = drill.check(lambda guard: cohort(guard, heads, packages, payload), scope)
    sites.require(revisions() == heads)
    return result


def qualify_day(source, schedule, streams):
    raise ValueError("attended qualification retired")


def main(source, *, rehearsal=False):
    inputs = day_inputs(source)
    heads, packages, payload, scope = inputs
    head = heads[-1]
    if rehearsal:
        def task(live):
            sites.require(build_release.revision() == head)
            return installed(MEASURED, payload, packages, head, live)
        with ExitStack() as stack:
            guard = Rehearsal(stack, payload)
            report = rehearse(task, guard)
            sites.require(guard.stopped and revisions() == heads)
        print("Rehearsal only", json.dumps(report, sort_keys=True))
        return
    # The timed groups have independent namespaces, databases, clocks,
    # signing material and watchdogs. Serialize all installed comparisons.
    with ThreadPoolExecutor(max_workers=3) as pool:
        runs = [pool.submit(exercise, name, payload, head) for name in GROUPS]
        check_cases([installed(case, payload, packages, head) for case in NATIVE])
        for run in runs:
            run.result()
    sites.require(revisions() == heads)
    print(sum(GROUPS.values()), "isolated checks and", len(NATIVE), "installed drills verified")
    return inputs


if __name__ == "__main__":
    if len(sys.argv) != 2 and not (len(sys.argv) == 3 and sys.argv[2] in ("--rehearse", "--check-day")):
        raise SystemExit("Pass only the verified bare peer directory")
    try:
        if sys.argv[2:] == ["--check-day"]:
            print("Preflight only", json.dumps(check_day(Path(sys.argv[1]).absolute()), sort_keys=True))
        else:
            main(Path(sys.argv[1]).absolute(), rehearsal=len(sys.argv) == 3)
    except Exception:
        raise SystemExit("qualification held") from None
