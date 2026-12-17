"""Public, isolated qualification of the recovery database upgrade."""
from base64 import b64encode
import json
from pathlib import Path
import re
import subprocess
import sys
from uuid import uuid4

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent/"frappe_qualification"), str(HERE.parent/"ci")]
import delivery
import run as launcher


def test_database(image):
    paths = (HERE/"migration_check.py", HERE.parent/"recovery/probe.py")
    if any(p.resolve() != p or not p.is_file() for p in paths):
        raise ValueError("migration input")
    data = {p.name: b64encode(p.read_bytes()).decode() for p in paths}
    name = "ohh-013-migration-"+uuid4().hex
    try:
        result = subprocess.run([*launcher.HUB, "--name", name, "-i", image,
                                 "timeout", "-s", "KILL", "123", "python3", "-IBu",
                                 "-c", launcher.BOOT, paths[0].name],
                                input=json.dumps(data).encode()+b"\n", capture_output=True,
                                timeout=145, check=False)
    finally:
        launcher.removed(name)
    if result.returncode or result.stdout or not re.fullmatch(
            rb"\.{9}\n-+\nRan 9 tests in \d+(?:\.\d+)?s\n\nOK\n", result.stderr):
        raise RuntimeError("incomplete database qualification")
    print("Verified 9 isolated migration cases and removal.")


if __name__ == "__main__":
    candidate = delivery.build("recovery")
    delivery.preflight(candidate)
    test_database(candidate)
