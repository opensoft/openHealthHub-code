"""From the code repository run python3 ci/validate.py with Docker available."""
from pathlib import Path
import subprocess
import time

root = Path(__file__).resolve().parents[1]
image = subprocess.check_output(
    ["docker", "build", "--quiet", "-f", "ci/Dockerfile", "."], text=True, cwd=root
).strip()
# No host mounts, inherited secrets or writable runtime image. PID 1 bounds
# the whole namespace even if the calling process exits or a test hangs.
run = [
    "docker", "run", "--rm", "--init=false", "--network=none", "--read-only",
    "--cap-drop=ALL", "--security-opt=no-new-privileges", "--ulimit", "core=0",
    "--log-driver=none", image, "timeout", "--signal=KILL",
]
start = time.monotonic()
probe = subprocess.run(
    [*run, "1s", "sh", "-ec", "sleep 30 & echo started && wait"],
    stdout=subprocess.PIPE, text=True, timeout=35,
)
elapsed = time.monotonic() - start
if probe.returncode != 137 or probe.stdout.strip() != "started" or not 1 <= elapsed < 30:
    raise SystemExit("independent expiry probe failed")
print("Independent watchdog stopped the one-second probe.", flush=True)

subprocess.run([*run, "300s", "sh", "-ec", """
    python3 -B /preflight.py
    /suite/isolation
    for binary in /suite/*; do
        if [ "$binary" != /suite/isolation ]; then "$binary"; fi
    done
"""], check=True)
