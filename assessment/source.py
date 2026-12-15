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
PACKAGES = "eee48bc4c2b755788c933063d5b5b5cc5f4df2247f1f3d054609d11193aa1868"
RUN = ["docker", "run", "--rm", "--init=false", "--network=none", "--read-only",
       "--cap-drop=ALL", "--security-opt=no-new-privileges", "--ulimit", "core=0",
       "--log-driver=none", "--memory=3g", "--memory-swap=3g", "--pids-limit=256",
       "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=2304m,mode=1777,nr_inodes=160000"]


def release(path):
    if path.is_symlink() or not path.is_file() or path.stat().st_size != 231252857:
        raise ValueError("release")
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != assess.RELEASE:
        raise ValueError("release")
    return data


def guarded(action, cleanup):
    try:
        return action()
    finally:
        if not cleanup():
            raise RuntimeError("cleanup")


def removed(name):
    for _ in range(20):
        found = subprocess.check_output(
            ["docker", "ps", "-aq", "--no-trunc", "--filter", f"name=^/{name}$",
             "--filter", "label=ohh.assessment=" + name], timeout=10, text=True).splitlines()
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
        for name in ("instance.py", "fixture.php", "router.php", "assess.py"):
            tar.add(HERE / name, arcname=name, recursive=False)
        for name in ("preflight.py", "retention.py"):
            tar.add(HERE.parent / "ci" / name, arcname=name, recursive=False)
        entry = tarfile.TarInfo("source.tgz")
        entry.size = len(data)
        tar.addfile(entry, io.BytesIO(data))
    return buffer.getvalue()


def exercise(path):
    archive = payload(release(path))
    name = "ohh-openemr-" + uuid.uuid4().hex
    command = [*RUN, "--name", name, "--label", "ohh.assessment=" + name, "-i", IMAGE,
               "timeout", "-s", "KILL", "600", "sh", "-ec",
               "umask 077\ncd /tmp\ntar xf -\npython3 -IB instance.py"]

    def invoke():
        return subprocess.run(command, input=archive, capture_output=True, timeout=630)

    result = guarded(invoke, lambda: removed(name))
    if result.returncode:
        raise RuntimeError("instance-stage-" + str(result.returncode))
    # Never print subprocess output or propagate a source-provided diagnostic.
    try:
        status = json.loads(result.stdout)
    except ValueError:
        raise RuntimeError("unexpected-instance-output") from None
    flags = ("installed", "discovery", "denied_without_grant", "issuer_verified")
    if (not isinstance(status, dict) or set(status) != {*flags, "subjects", "visits", "registration", "consent", "consent_http"}
            or type(status["consent_http"]) is not int or not 0 <= status["consent_http"] < 600
            or status["consent"] not in ("unavailable", "interaction-required", "issuer-mismatch",
                                         "rejected", "redirect-unverified")
            or status["registration"] not in assess.REGISTRATION
            or any(type(status[key]) is not bool for key in flags)
            or any(type(status[k]) is not int or status[k] not in range(3)
                   for k in ("subjects", "visits"))):
        raise RuntimeError("unexpected-instance-output")
    status["removed"] = True
    reason = "no-grant" if status["issuer_verified"] else "missing-control"
    status["report"] = assess.report({"identity": ("unproven", reason)}, {}, True)
    return status


if __name__ == "__main__":
    outcome = exercise(Path(sys.argv[1]))
    print(json.dumps(outcome, sort_keys=True))
    sys.exit(0 if outcome["report"]["complete"] else 2)
