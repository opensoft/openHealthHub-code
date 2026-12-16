"""Out-of-process interruption and scoped removal of the actual packaged service."""
from pathlib import Path
import json
import subprocess
from unittest.mock import patch
import sys
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import accept
import drill
import target
from target import check
from test_configuration import binding

STAGES = ("reserved", "staged", "initialized", "installed")
SENTINEL = """
p = root/'other'
p.write_bytes(os.urandom(32))
p.chmod(0o640)
out(snapshot())
"""


def scratch(machine):
    return machine.view("out(sorted(p.name for p in Path.cwd().iterdir()))")


def interrupt(machine, action, stages):
    before = scratch(machine)
    with subprocess.Popen(machine.argv(), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as proc:
        try:
            proc.stdin.write(machine.packet(action))
            proc.stdin.flush()
            for stage in stages:
                frame = target.read(proc)
                check(frame["state"] == stage and frame.get("continue") is True, "missing durable milestone")
                if stage != stages[-1]:
                    proc.stdin.write(b"continue\n")
                    proc.stdin.flush()
            # Only the operator is alive at a durable boundary. Address it by the
            # verified executable and exact command, never a host PID.
            check(machine.quiet(), "service during pending setup")
            outcome = machine.view("""
import signal
matches = []
for p in Path('/proc').glob('[0-9]*/cmdline'):
    if int(p.parent.name) == os.getpid():
        continue
    parts = p.read_bytes().split(b'\\0')
    if parts[:3] == [b'python3', b'-IBu', b'-c'] and b'def operate(stream):' in parts[3]:
        matches.append(int(p.parent.name))
pid, = matches
os.kill(pid, signal.SIGKILL)
out('stopped')
""")
            check(outcome == "stopped" and proc.wait(timeout=15) == 137, "interruption")
            check(scratch(machine) == before, "unowned bootstrap data")
        finally:
            if proc.poll() is None:
                target.stop_client(proc, 15)


def same(machine, snapshot):
    check(machine.snapshot() == snapshot and machine.quiet(), "unrelated mutation")


def reject_mount(bundle):
    profile = target.sandbox.profile("target")
    adjusted = [arg.replace(":rw,exec,", ":rw,noexec,") for arg in profile]
    check(adjusted != profile, "no negative profile")
    with patch.object(target.sandbox, "profile", return_value=adjusted), \
            target.private(*bundle, drill.dependencies()) as machine:
        machine.provision(binding())
        initial = machine.view(SENTINEL)
        for action in ("preflight", "apply"):
            result = machine.command(action, refuse=True)
            check(result == {"error": "isolation"}, "non-executable target")
            same(machine, initial)


def removal(machine, initial):
    check(machine.command("remove")["state"] == "empty", "incomplete removal")
    same(machine, initial)
    check(machine.plan is None and machine.keys is None, "retained credentials")


def fresh_credentials(machine, used):
    machine.provision(binding())
    fingerprints = machine.fingerprints()
    check(len(fingerprints) == 10 and used.isdisjoint(fingerprints), "repeated authority")
    used.update(fingerprints)


def recovery(bundle):
    with target.private(*bundle, drill.dependencies()) as machine:
        used = set()
        initial = machine.view(SENTINEL)
        for index, stage in enumerate(STAGES):
            fresh_credentials(machine, used)
            interrupt(machine, "walk", STAGES[:index+1])
            check(machine.command("status")["state"] == stage, "unrecoverable state")
            if stage != "installed":
                machine.command("start", refuse=True)
                check(machine.quiet(), "partial stack active")
            check(machine.command("apply")["state"] == "installed", "resume")
            check(machine.inventory(), "changed inventory")
            after = machine.snapshot()
            machine.command("apply")
            same(machine, after)
            interrupt(machine, "walk-remove", ["removing"])
            machine.command("start", refuse=True)
            removal(machine, initial)
            print("Interrupted, resumed and removed", stage, flush=True)
        for index in range(3):
            fresh_credentials(machine, used)
            interrupt(machine, "walk", STAGES[:index+1])
            removal(machine, initial)
        check(machine.view("out(snapshot())") == initial, "sentinel")
        print("Reversed each incomplete milestone", flush=True)


def active_change(bundle, entry):
    with target.private(*bundle, drill.dependencies()) as machine:
        machine.provision(binding())
        machine.command("apply")
        marker = machine.snapshot()["exchange/owner"]
        with machine.start() as child:
            check(target.read(child)["result"] == "ready", "missing service")
            machine.view("p=root/'exchange/"+entry+"'\np.write_bytes(b'# unowned')\nout(True)")
            check(target.stop_client(child, 35) == 1, "adopted foreign state")
            check(child.stdout.read() == b'{"error":"ownership"}\n', "unverified change")
        after = machine.snapshot()
        check(after["exchange/owner"] == marker, "resigned changed resources")
        machine.command("remove", refuse=True)
        same(machine, after)


def interrupted_command(bundle):
    with target.private(*bundle, drill.dependencies()) as machine:
        scope = binding()
        machine.provision(scope)
        machine.command("apply")
        marker = machine.snapshot()["exchange/owner"]
        path = drill.Live([None]*6, scope, machine, drill.verify_adapters(machine.files))
        path.open()
        with path.hub as child:
            machine.view("p=root/'exchange/journal/checkpoint.staged'\np.write_bytes(b'foreign')\nout(True)")
            try:
                path.status()
            except AssertionError as exc:
                check(str(exc) == "supervisor refusal ownership", "unexpected refusal")
            else:
                raise AssertionError("forwarded before journal validation")
            check(target.stop_client(child, 35) == 1, "operator exit")
        after = machine.snapshot()
        check(after["exchange/owner"] == marker and
              "exchange/journal/checkpoint.staged" in after, "modified foreign state")
        machine.command("remove", refuse=True)
        same(machine, after)


def walk(machine, stages):
    with subprocess.Popen(machine.argv(), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as child:
        try:
            child.stdin.write(machine.packet("walk"))
            child.stdin.flush()
            for stage in stages:
                frame = target.read(child)
                check(frame["state"] == stage and frame.get("continue") is True, "missing prompt")
                child.stdin.write(b"continue\n")
                child.stdin.flush()
            frame = target.read(child)
            check(frame["state"] == "installed" and "continue" not in frame, "terminal reply")
            check(target.stop_client(child, 15) == 0 and not child.stdout.read(), "walk exit")
        finally:
            if child.poll() is None:
                target.stop_client(child, 15)


def walk_completion(bundle):
    with target.private(*bundle, drill.dependencies()) as machine:
        initial = machine.view(SENTINEL)
        used = set()
        for resume in (False, True):
            fresh_credentials(machine, used)
            if resume:
                interrupt(machine, "walk", STAGES[:2])
            walk(machine, STAGES[2:] if resume else STAGES)
            walk(machine, ())
            removal(machine, initial)


def conflicts(bundle):
    reject_mount(bundle)
    interrupted_command(bundle)
    walk_completion(bundle)
    for entry in ("data/base/other", "data/postgresql.conf", "journal/witness.new", "journal/checkpoint"):
        active_change(bundle, entry)
    with target.private(*bundle, drill.dependencies()) as machine:
        machine.provision(binding())
        initial = machine.view(SENTINEL)
        machine.command("apply")
        check("exchange/owner" in machine.snapshot(), "missing owner record")
        for mutation in ("root/'exchange/owner'", "root/'exchange/release/bin/recovery'",
                         "root/'exchange/data/postgresql.conf'", "root/'exchange/data/base'",
                         "root/'exchange/journal/witness'"):
            machine.view("p="+mutation+"\np.rename(root/'saved')\nout(True)")
            before = machine.snapshot()
            for action in ("start", "apply", "remove"):
                machine.command(action, refuse=True)
                same(machine, before)
            machine.view("p="+mutation+"\n(root/'saved').rename(p)\nout(True)")
        for directory in ("data/base", "release"):
            path = "root/'exchange/"+directory+"/unexpected'"
            machine.view("("+path+").mkdir()\nout(True)")
            before = machine.snapshot()
            for action in ("start", "apply", "remove"):
                machine.command(action, refuse=True)
                same(machine, before)
            machine.view("("+path+").rmdir()\nout(True)")
        machine.view("p=root/'exchange/foreign'\np.write_bytes(os.urandom(8))\nout(True)")
        before = machine.snapshot()
        machine.command("remove", refuse=True)
        same(machine, before)
        machine.view("(root/'exchange/foreign').unlink()\nout(True)")
        removal(machine, initial)


def reject_signer(machine, before):
    builder = drill.build_release
    signer = builder.read(machine.metadata["code"], "distribution/signing.py")
    digest = machine.trust["digest"]
    different = json.loads(target.sandbox.private_job("sign", signer, digest.encode()))
    check(different["signer"] != machine.trust["signer"], "reused signer")
    metadata, _ = drill.seal.verify(machine.data, **different)
    check(metadata == machine.metadata, "re-endorsement mismatch")
    for action in ("apply", "start", "remove"):
        result = machine.command(action, auth=different, refuse=True)
        check(result == {"error": "ownership"}, "unverified signer change")
        same(machine, before)


def verify_restore(path, observed):
    generation = path.status()["generation"]
    path.ok("operator", "backup")
    restored = path.ok("operator", "restore")
    check(restored["generation"] > generation and restored["path"] == "paused", "restore authority")
    path.stop()
    path.open()
    status = path.status()
    for name in ("revision", "generation", "receipts", "consumed", "expires", "path"):
        check(status[name] == restored[name], "restore restart")
    check(status["receipts"] == 1 and path.ledger() == observed, "restore outcome")


def populated(machine, path):
    initial = machine.view(SENTINEL)
    machine.command("apply")
    item = accept.transaction(machine, path)
    prior = path.status()
    observed = path.ledger()
    machine.command("apply", refuse=True)
    check(path.status()["revision"] == prior["revision"], "concurrent change")
    path.stop()
    before = machine.snapshot()
    machine.command("apply")
    same(machine, before)
    reject_signer(machine, before)
    plan, other = drill.target.provision(machine.identity, machine.trust["digest"], binding())
    for action in ("apply", "start", "remove"):
        machine.command(action, plan=plan, keys=other, refuse=True)
        same(machine, before)
    path.open()
    current = path.status()
    for key in ("revision", "expires", "generation", "decisions", "receipts", "jobs", "path"):
        check(prior[key] == current[key], "changed committed state " + key)
    check(path.admit(item) == "known" and path.ledger() == observed, "duplicate")
    verify_restore(path, observed)
    path.stop()
    identities = machine.identities()
    removal(machine, initial)
    return identities


class Lifecycle(unittest.TestCase):
    def test_interrupted(self):
        recovery(self.bundle)

    def test_conflicts(self):
        conflicts(self.bundle)

    def test_populated(self):
        outcome = drill.acceptance(self.bundle, drill.sites.inputs(self.root), populated)
        self.assertTrue(outcome["removed"])


if __name__ == "__main__":
    Lifecycle.root = Path(sys.argv.pop()).resolve(strict=True)
    Lifecycle.bundle = drill.prepare()
    unittest.main()
