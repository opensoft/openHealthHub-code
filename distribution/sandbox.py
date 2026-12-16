"""Ephemeral launch profiles for the three independent roles."""
import json
import subprocess
import uuid

import seal

IMAGES = {"build": seal.BUILDER, "target": seal.RUNTIME, "sign": seal.RUNTIME}


def profile(role):
    limit = "4096m" if role == "build" else "768m"
    mode = {"build": "exec,size=3072m", "sign": "noexec,size=32m",
            "target": "noexec,size=48m"}[role]
    access = "uid=65534,gid=65534,mode=0700" if role == "target" else "mode=1777"
    args = ["docker", "run", "--rm", "--pull=never", "--network=none", "--read-only",
            "--init=false", "--cap-drop=ALL", "--security-opt=no-new-privileges",
            "--user=65534:65534", "--log-driver=none", "--pids-limit=256",
            "--ulimit", "core=0", "--memory="+limit, "--memory-swap="+limit,
            "--tmpfs", "/tmp:rw,nosuid,nodev,"+access+","+mode,
            "-e", "HOME=/tmp", "--workdir=/tmp"]
    if role == "target":
        args += ["--tmpfs", "/run/openhealthhub:rw,exec,nosuid,nodev,uid=65534,gid=65534,mode=0700,size=448m"]
    return args


def image(role):
    identity = "sha256:" + IMAGES[role]
    info, = json.loads(subprocess.check_output(["docker", "image", "inspect", identity],
                                               timeout=12, stderr=subprocess.DEVNULL))
    seal.require((info["Id"], info["Os"], info["Architecture"]) ==
                 (identity, "linux", "amd64"), "image")
    return identity


def private_job(role, script, payload):
    name = "ohh-012-" + role + "-" + uuid.uuid4().hex
    seconds = 600 if role == "build" else 20
    command = [*profile(role), "--name", name, "-i", image(role), "timeout", "-s", "KILL",
               str(seconds), "python3", "-IBu", "-c", script.decode()]
    result = subprocess.run(command, input=payload, timeout=seconds+25,
                            capture_output=True, check=False)
    seal.require(result.returncode == 0, role)
    seal.require(not subprocess.check_output(
        ["docker", "ps", "-aq", "--filter", "name=^/"+name+"$"], timeout=10), "cleanup")
    return result.stdout
