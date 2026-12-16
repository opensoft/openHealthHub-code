"""Launch only reviewed test inputs on the isolated delivery image."""
import json
from pathlib import Path
import subprocess as sp
import sys
from uuid import uuid4

HERE = Path(__file__).resolve().parent
CODE = HERE.parent
sys.path[:0] = [str(CODE/"frappe_qualification"), str(CODE/"ci")]
import run as launcher
import delivery

SUITES = ("test_restart.py", "test_workers.py", "test_restore.py", "test_handback.py",
          "test_findings.py", "test_shape.py")
CHECK = "check.py"
FILES = ("probe.py", CHECK, *SUITES)


def upload(names):
    from base64 import b64encode
    data = {}
    for name in names:
        path = HERE / name
        if not path.is_file() or path.resolve() != path or path.parent != HERE:
            raise ValueError("missing rehearsal input")
        data[name] = b64encode(path.read_bytes()).decode()
    return data


def tests(image, *, lifetime=False):
    files = ("probe.py", CHECK, "test_lifetime.py") if lifetime else FILES
    label = "ohh-011-" + uuid4().hex
    try:
        result = sp.run([*launcher.HUB, "--name", label, "-i", image,
                         "timeout", "-s", "KILL", "300", "python3", "-IBu",
                         "-c", launcher.BOOT, CHECK],
                        input=json.dumps(upload(files)).encode()+b"\n",
                        stdout=sp.PIPE, stderr=sp.PIPE, timeout=335)
    finally:
        launcher.removed(label)
    if result.stderr or result.returncode:
        raise RuntimeError("unverified recovery run")
    report = json.loads(result.stdout)
    if set(report) != {"count", "failed"} or type(report["count"]) is not int:
        raise ValueError("incomplete recovery result")
    return report


if __name__ == "__main__":
    import re
    image = delivery.build("recovery")
    delivery.preflight(image)
    report = tests(image)
    for case, reason, line in report["failed"]:
        if re.fullmatch("test_[a-z_]{1,68}", case) and reason in (
                "missing", "assertion", "exception") and type(line) is int:
            print(case, reason, line)
    if report["failed"] or report["count"] != 54:
        raise SystemExit("incomplete recovery acceptance")
    if tests(image, lifetime=True) != {"count": 1, "failed": []}:
        raise SystemExit("incomplete duration acceptance")
    print("Verified", report["count"]+1, "recovery cases and removal.")
