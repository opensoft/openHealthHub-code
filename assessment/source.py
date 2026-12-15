"""Host side of the isolated OpenEMR experiment. No credentials or site inputs."""
import hashlib
import io
import json
from pathlib import Path
import subprocess
import tarfile
import time
import uuid
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import assess
IMAGE = "sha256:e6694f17bc6597c9168a9b6f816c10c7a76cb9ae714aa6b16dc6f39fed6c2680"
RUN = ["docker", "run", "--rm", "--init=false", "--network=none", "--read-only",
       "--cap-drop=ALL", "--security-opt=no-new-privileges", "--ulimit", "core=0",
       "--log-driver=none", "--memory=3g", "--memory-swap=3g", "--pids-limit=256",
       "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=2304m,mode=1777,nr_inodes=160000"]


def release(path):
    if path.is_symlink() or not path.is_file() or path.stat().st_size != 231252857:
        raise ValueError("release")
    with path.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != assess.RELEASE:
            raise ValueError("release")
        stream.seek(0)
        return payload(stream)


def guarded(action, cleanup):
    try:
        return action()
    finally:
        try:
            removed_ok = cleanup()
        except (OSError, subprocess.SubprocessError):
            raise RuntimeError("cleanup") from None
        if not removed_ok:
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


def payload(data):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as tar:
        for name in ("instance.py", "fixture.php", "router.php", "assess.py", "consent.py", "history.py"):
            tar.add(HERE / name, arcname=name, recursive=False)
        for name in ("preflight.py", "retention.py"):
            tar.add(HERE.parent / "ci" / name, arcname=name, recursive=False)
        entry = tarfile.TarInfo("source.tgz")
        entry.size = 231252857
        tar.addfile(entry, data)
    return buffer.getvalue()


def exercise(path):
    archive = release(path)
    name = "ohh-openemr-" + uuid.uuid4().hex
    command = [*RUN, "--name", name, "--label", "ohh.assessment=" + name, "-i", IMAGE,
               "timeout", "-s", "KILL", "600", "sh", "-ec",
               "umask 077\ncd /tmp\ntar xf -\npython3 -IB instance.py"]

    def invoke():
        return subprocess.run(command, input=archive, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, timeout=630)

    try:
        result = guarded(invoke, lambda: removed(name))
    except (OSError, subprocess.SubprocessError):
        return interrupted("transport")
    if result.returncode:
        return interrupted("missing-control")
    # Never print subprocess output or propagate a source-provided diagnostic.
    try:
        status = json.loads(result.stdout)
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


def result_summary(status):
    """Only known checkpoints with independently typed, bounded observations."""
    expected = dict(installed=True, discovery=True, issuer_verified=True, denied_without_grant=True,
                    subjects=2, visits=2, registration="registered", authorized_histories=2,
                    consent="authorized", consent_denied=True)
    if not isinstance(status, dict):
        raise RuntimeError("unexpected-instance-output")
    legacy = set(status) == {*expected, "link_ms"}
    stopped = status.get("stopped")
    if stopped == "identity":
        validate(status, dict(expected, stopped="identity", reason="ambiguous"), set())
        return interrupted("ambiguous")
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
        targets = 0 if status.get("targets") == 0 else 2
        compared = dict.fromkeys(assess.CAPABILITIES[1:6], "constant")
        if not targets:
            claims = status.get("compared")
            if isinstance(claims, dict) and claims.get("provenance") == "patient-scope-denied":
                compared["provenance"] = "patient-scope-denied"
                results["provenance"] = ("unproven", "patient-scope-denied")
            else:
                compared["provenance"] = "unavailable"
        # Two histories at six checkpoints, with three independent wrong bindings per read.
        expected.update(assertions=2, targets=targets, compared=compared, rejected_bindings=2 * 6 * 3)
        results.update({key: ("unsupported", value) for key, value in compared.items()
                        if value == "constant"})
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
    expected.pop("compared", None)
    return {**expected, "removed": True, "report": assess.report(results, timing, True)}


if __name__ == "__main__":
    try:
        outcome = exercise(Path(sys.argv[1]))
    except (IndexError, OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        raise SystemExit("assessment could not be verified") from None
    print(json.dumps(outcome, sort_keys=True))
    sys.exit(0 if outcome["report"]["complete"] else 2)
