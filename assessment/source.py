"""Host side of the isolated OpenEMR experiment. No credentials or site inputs."""
from contextlib import ExitStack
from functools import partial
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tarfile
import time
import uuid

ARCHIVE = Path.home() / ".cache" / "openhealthhub-006" / "openemr-8.6.0.tar.gz"
ARCHIVE_SIZE = 231252857
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import assess
import consent

# Independent of the active release pin. A future build needs its own decision.
INELIGIBLE_860 = "ffc403fa9e3df16fd2fc5e24d6064d89ddc2fa7970113d06974556c9f6f17eb8"
IMAGE = "sha256:e6694f17bc6597c9168a9b6f816c10c7a76cb9ae714aa6b16dc6f39fed6c2680"
RUN = ["docker", "run", "--rm", "--init=false", "--network=none", "--read-only",
       "--cap-drop=ALL", "--security-opt=no-new-privileges", "--ulimit", "core=0",
       "--log-driver=none", "--memory=3g", "--memory-swap=3g", "--pids-limit=256",
       "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=2304m,mode=1777,nr_inodes=160000"]


def open_archive():
    """Walk the fixed cache location without following links, even during replacement."""
    with ExitStack() as directories:
        parent = None
        for part in ARCHIVE.parent.parts:
            parent = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
            directories.callback(os.close, parent)

        def opener(name, flags):
            return os.open(name, flags | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)

        # FileIO owns the descriptor even if opening a directory fails.
        return open(ARCHIVE.name, "rb", opener=opener)


def release(path):
    # The argument confirms the pinned location. Never open a caller-supplied path.
    if path != ARCHIVE:
        raise ValueError("release")
    try:
        with open_archive() as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size != ARCHIVE_SIZE:
                raise ValueError("release")
            if hashlib.file_digest(stream, "sha256").hexdigest() != assess.RELEASE:
                raise ValueError("release")
            stream.seek(0)
            return payload(stream)
    except OSError:
        raise ValueError("release") from None


def guarded(action, cleanup):
    try:
        return action()
    finally:
        try:
            removed_ok = cleanup()
        except (OSError, subprocess.SubprocessError):
            raise RuntimeError("cleanup") from None
        if removed_ok is not True:
            raise RuntimeError("cleanup")


def removed(name):
    for _ in range(20):
        found = subprocess.check_output(
            ["docker", "ps", "-aq", "--no-trunc", "--filter", f"name=^/{name}$",
             "--filter", "label=ohh.assessment=" + name], timeout=10, text=True, stderr=subprocess.DEVNULL).splitlines()
        if not found:
            return True
        if len(found) != 1:
            return False
        subprocess.run(["docker", "rm", "-f", found[0]], timeout=15,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(.2)
    return False


def probe_image(name, script, abandon):
    command = [*RUN, "--name", name, "--label", "ohh.assessment=" + name, "-i", IMAGE,
               "timeout", "-s", "KILL", "5" if abandon else "30", "python3", "-IB", "-"]
    if abandon:
        command.append("abandon")
    start = time.monotonic()
    result = subprocess.run(command, input=script, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, timeout=55)
    elapsed = time.monotonic() - start
    if result.returncode != (137 if abandon else 0):
        raise RuntimeError("preflight")
    if abandon and (not 5 <= elapsed < 40 or b"Watchdog armed with disposable canaries" not in result.stdout):
        raise RuntimeError("preflight")
    # Expiry must clean up without assistance from the launcher.
    for _ in range(10):
        if not subprocess.check_output(["docker", "ps", "-aq", "--filter", f"name=^/{name}$"],
                                       stderr=subprocess.DEVNULL, timeout=10).strip():
            return
        time.sleep(.2)
    raise RuntimeError("preflight")


def preflight():
    ci = HERE.parent / "ci"
    gate = (ci / "retention.py").read_text()
    call = 'runpy.run_path("/preflight.py")'
    if gate.count(call) != 1:
        raise RuntimeError("preflight")
    script = gate.replace(call, "exec(" + repr((ci / "preflight.py").read_text()) + ")").encode()
    for abandon in (True, False):
        name = "ohh-preflight-" + uuid.uuid4().hex
        guarded(partial(probe_image, name, script, abandon), partial(removed, name))


def payload(data):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as tar:
        for name in ("instance.py", "fixture.php", "router.php", "assess.py", "consent.py", "history.py"):
            tar.add(HERE / name, arcname=name, recursive=False)
        for name in ("preflight.py", "retention.py"):
            tar.add(HERE.parent / "ci" / name, arcname=name, recursive=False)
        entry = tarfile.TarInfo("source.tgz")
        entry.size = ARCHIVE_SIZE
        tar.addfile(entry, data)
    return buffer.getvalue()


def observe_instance(path):
    archive = release(path)
    name = "ohh-openemr-" + uuid.uuid4().hex
    command = [*RUN, "--name", name, "--label", "ohh.assessment=" + name, "-i", IMAGE,
               "timeout", "-s", "KILL", "600", "sh", "-ec",
               'umask 077\nwork=$(mktemp -d /tmp/ohh.XXXXXXXX)\ncd "$work"\ntar xf -\npython3 -IB instance.py']

    def invoke():
        return subprocess.run(command, input=archive, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, timeout=630)

    try:
        result = guarded(invoke, partial(removed, name))
    except (OSError, subprocess.SubprocessError):
        return interrupted("transport")
    if result.returncode:
        return interrupted("missing-control")
    # Never print subprocess output or propagate a source-provided diagnostic.
    try:
        status = consent.decode(result.stdout)
    except ValueError:
        raise RuntimeError("unexpected-instance-output") from None
    return result_summary(status)


def interrupted(reason):
    rows = dict.fromkeys(assess.CAPABILITIES, ("unproven", reason))
    return {"removed": True, "report": assess.report(rows, {}, True)}


def validate(status, expected, fields):
    if (set(status) != set(expected) | fields
            or any(type(status[k]) is not type(v) or status[k] != v for k, v in expected.items())):
        raise RuntimeError("unexpected-instance-output")


def record_comparison(status, expected, results):
    targets = 0 if status.get("targets") == 0 else 2
    compared = dict.fromkeys(assess.CAPABILITIES[1:6], "constant")
    if not targets:
        claims = status.get("compared")
        if isinstance(claims, dict) and claims.get("provenance") == "patient-scope-denied":
            expected.update(trial_refusals=6, control_refusals=6)
            compared["provenance"] = "patient-scope-denied"
            results["provenance"] = ("unproven", "patient-scope-denied")
        else:
            compared["provenance"] = "unavailable"
    # Two histories at six checkpoints, with three independent wrong bindings per read.
    expected.update(assertions=2, targets=targets, compared=compared, rejected_bindings=2 * 6 * 3)
    results.update({key: ("unsupported", value) for key, value in compared.items()
                    if value == "constant"})


def record_loss(status, expected, results, fields, stopped, legacy):
    if stopped in (None, "permission"):
        fields.add("link_ms")
        results["link"] = ("supported", "denied")
    if not legacy and not stopped:
        fields.update(("decision", "permission_ms", "baseline_ms"))
        expected["unaffected"] = True
    elif stopped == "permission" and "baseline_ms" in status:
        fields.add("baseline_ms")

    validate(status, expected, fields)
    timing = {key[:-3]: status[key] for key in fields if key.endswith("_ms")}
    if any(type(t) is not int or not 0 <= t <= 600_000 for t in timing.values()):
        raise RuntimeError("unexpected-instance-output")
    if "permission" in timing:
        verdict, elapsed = assess.loss("baseline" in timing, True, status["unaffected"],
                                       status["decision"], 0, timing["permission"])
        if elapsed is None:
            raise RuntimeError("unexpected-instance-output")
        results["permission"] = verdict, "denied" if verdict == "supported" else "still-allowed"
    return timing


def initial_failure(status):
    """An early stop cannot carry patient counts or timing observations."""
    reason = status.get("reason")
    if reason not in ("ambiguous", "transport", "missing-control"):
        raise RuntimeError("unexpected-instance-output")
    validate(status, {"installed": True, "stopped": "initial", "reason": reason}, set())
    return interrupted(reason)


def result_summary(status):
    """Only known checkpoints with independently typed, bounded observations."""
    if not isinstance(status, dict):
        raise RuntimeError("unexpected-instance-output")
    expected = {"installed": True, "discovery": True, "issuer_verified": True,
                "denied_without_grant": True, "subjects": 2, "visits": 2,
                "registration": "registered", "authorized_histories": 2,
                "consent": "authorized", "consent_denied": True}
    stopped = status.get("stopped")
    if stopped == "initial":
        return initial_failure(status)
    if stopped == "identity":
        validate(status, {**expected, "stopped": "identity", "reason": "ambiguous"}, set())
        return interrupted("ambiguous")
    legacy = set(status) == {*expected, "link_ms"}
    fields = set()
    results = {"identity": ("supported", "distinct")}
    if "stopped" in status:
        reason = status.get("reason")
        if stopped not in ("history", "link", "permission") or reason not in ("missing-control", "transport"):
            raise RuntimeError("unexpected-instance-output")
        fields.update(("stopped", "reason"))
        for key in (assess.CAPABILITIES[1:6] if stopped == "history" else (stopped,)):
            results[key] = ("unproven", reason)
    if not legacy and stopped != "history":
        record_comparison(status, expected, results)
    timing = record_loss(status, expected, results, fields, stopped, legacy)
    expected.pop("compared", None)
    if "trial_refusals" in expected:
        expected["provenance_refusals"] = expected.pop("trial_refusals") + expected.pop("control_refusals")
    return {**expected, "removed": True, "report": assess.report(results, timing, True)}


def exercise(path):
    """Apply the owner's 006 decision only to a validated, cleaned-up run."""
    outcome = observe_instance(path)
    report = outcome["report"]
    rows = report["results"]
    # A refusal is evidence about this interface, never clinician attribution.
    # Keep assess.report's direct evidence predicate independent of this outcome.
    reproduced = (
        assess.RELEASE == INELIGIBLE_860 and outcome["removed"] is True
        and outcome.get("unaffected") is True and outcome.get("targets") == 0
        and outcome.get("rejected_bindings") == 36 and outcome.get("provenance_refusals") == 12
        and report["complete"] is False
        and set(report["milliseconds"]) == {"baseline", "permission", "link"}
        and rows["identity"] == ("supported", "distinct")
        and rows["provenance"] == ("unproven", "patient-scope-denied")
        and all(rows[key] == ("unsupported", "constant")
                for key in ("finality", "confirmation", "correction", "withdrawal"))
        and rows["permission"] == rows["link"] == ("supported", "denied")
    )
    return dict(outcome, assessment_complete=reproduced, clinical_eligible=False,
                disposition="ineligible" if reproduced else "inconclusive")


def exit_code(outcome):
    if (outcome["assessment_complete"] is True and outcome["disposition"] == "ineligible"
            and outcome["clinical_eligible"] is False):
        return 0
    return 2


if __name__ == "__main__":
    try:
        if len(sys.argv) != 2:
            raise ValueError("usage")
        if sys.argv[1] == "--preflight":
            preflight()
            print("Assessment preflight passed. Independent expiry (137), normal exit (0) and removal verified.")
            sys.exit(0)
        outcome = exercise(Path(sys.argv[1]))
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        raise SystemExit("assessment could not be verified") from None
    print(json.dumps(outcome, sort_keys=True))
    sys.exit(exit_code(outcome))
