"""Qualify only the isolated synthetic pilot. No host mounts, ports or database."""
import argparse
import re
from pathlib import Path
import subprocess
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]
RUN = [
    "docker", "run", "--rm", "--init=false", "--network=none", "--read-only",
    "--cap-drop=ALL", "--security-opt=no-new-privileges", "--ulimit", "core=0",
    "--memory=768m", "--memory-swap=768m", "--log-driver=none", "--tmpfs",
    "/tmp:rw,noexec,nosuid,nodev,size=384m,mode=1777",
]


def build(target):
    image = subprocess.check_output(
        ["docker", "build", "--quiet", "--target", target,
         "-f", "ci/Dockerfile.delivery", "."], cwd=ROOT, text=True,
    ).strip()
    if not re.fullmatch("sha256:[0-9a-f]{64}", image):
        raise SystemExit("invalid build output")
    return image


def launch(image, command, *, name=None, **options):
    name = name or "ohh-run-" + uuid.uuid4().hex
    result = None
    try:
        pipe = ["--interactive"] if options.get("input") else []
        result = subprocess.run([*RUN, *pipe, "--name", name, image, *command], **options)
        return result
    finally:
        # A disconnected client can leave a never-started container.
        # Only remove our exact image and unique name while still Created.
        if result is None or result.returncode == 125:
            probe = subprocess.run(
                ["docker", "ps", "-aq", "--no-trunc", "--filter", "status=created",
                 "--filter", "ancestor=" + image, "--filter", "name=^/" + name + "$"],
                text=True, capture_output=True, timeout=30, check=True,
            )
            cid = probe.stdout.strip()
            if re.fullmatch("[0-9a-f]{64}", cid):
                subprocess.run(["docker", "rm", cid], check=True, timeout=30)


def preflight(image):
    name = "ohh-expiry-" + uuid.uuid4().hex
    then = time.monotonic()
    result = launch(
        image, ["timeout", "--signal=KILL", "5s",
         "python3", "-I", "/retention.py", "abandon"],
        name=name, stdout=subprocess.PIPE, text=True, timeout=48,
    )
    elapsed = time.monotonic() - then
    print(result.stdout, end="", flush=True)
    if (result.returncode != 137 or not 5 <= elapsed < 40 or
            "Watchdog armed with disposable canaries" not in result.stdout):
        raise SystemExit("abandoned run did not expire as expected")
    for _ in range(10):
        if not subprocess.check_output(
            ["docker", "ps", "-aq", "--filter", "name=^/" + name + "$"]
        ).strip():
            break
        time.sleep(0.2)
    else:
        raise SystemExit("disposable namespace survived expiry")
    print("Independent watchdog expired. Abandoned namespace and volatile mounts removed.", flush=True)
    launch(image, ["timeout", "--signal=KILL", "30s",
                    "python3", "-I", "/retention.py"], timeout=60, check=True)
    print("Entry preflight passed.", flush=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--preflight", action="store_true")
    args = parser.parse_args()
    preflight(build("gate"))
    if args.preflight:
        return
    image = build("suite")
    launch(image, ["timeout", "--signal=KILL", "300s",
                    "sh", "-ec", """
        umask 077
        python3 -I /retention.py
        mkdir -m 700 /tmp/socket
        initdb -D /tmp/data --auth-local=peer --auth-host=reject --no-locale -E UTF8 >/dev/null
        pg_ctl -D /tmp/data -o "-k /tmp/socket -h '' -c log_min_messages=fatal -c log_min_error_statement=panic -c shared_buffers=16MB" -w start >/dev/null
        trap 'pg_ctl -D /tmp/data -m immediate -w stop >/dev/null' EXIT
        /suite/delivery --test-threads=1
    """], check=True, timeout=340)


if __name__ == "__main__":
    main()
