"""Build offline, then run only the test executables inside disposable Linux namespaces."""
import errno
import json
from pathlib import Path
import resource
import socket
import subprocess
import sys

ROOT = Path(__file__).resolve().parent
BUDGET = 300


def require(ok, message):
    if not ok:
        raise SystemExit(message)


def binaries():
    args = ["cargo", "test", "--locked", "--offline", "--no-run", "--message-format=json"]
    rows = subprocess.check_output(args, cwd=ROOT, text=True).splitlines()
    tests = {}
    for row in map(json.loads, rows):
        if row["reason"] == "compiler-artifact" and row["profile"]["test"] and row["executable"]:
            name = row["target"]["name"]
            require(name not in tests, "duplicate test binary")
            tests[name] = row["executable"]
    require({"isolation", "authorization"} <= tests.keys(), "missing acceptance binary")
    return tests


def boundary():
    require(socket.if_nameindex() == [(1, "lo")], "unexpected network device")
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        with socket.create_connection(listener.getsockname(), timeout=2):
            listener.accept()[0].close()
    # UDP connect checks route selection without transmitting a packet.
    for family, address in [(socket.AF_INET, "192.0.2.1"), (socket.AF_INET6, "2001:db8::1")]:
        try:
            with socket.socket(family, socket.SOCK_DGRAM) as probe:
                result = probe.connect_ex((address, 443))
        except OSError as exc:
            result = exc.errno
        require(result in (errno.ENETUNREACH, errno.EAFNOSUPPORT), "unexpected outbound route")
    require(not Path("/home").exists() and not Path("/mnt").exists(), "host mount visible")
    require(resource.getrlimit(resource.RLIMIT_CORE) == (0, 0), "core dumps enabled")
    print("loopback available, external routes blocked, no host home or core dumps", flush=True)


def sandbox():
    return ["bwrap", "--unshare-all", "--as-pid-1", "--die-with-parent", "--new-session",
            "--cap-drop", "ALL", "--clearenv", "--setenv", "PATH", "/usr/bin:/bin",
            "--ro-bind", "/usr", "/usr", "--symlink", "usr/lib", "/lib",
            "--symlink", "usr/lib64", "/lib64", "--symlink", "usr/bin", "/bin",
            "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--chdir", "/tmp"]


def watchdog(seconds):
    # The supervisor is namespace PID 1. On its exit Linux kills every
    # descendant, even orphaned children in their own process group.
    return ["--", "/usr/bin/timeout", "--foreground", "--preserve-status", "--signal=KILL", str(seconds),
            "/usr/bin/python3", "-I"]


def verify_expiry(probe):
    # GNU timeout preserves the killed child's shell status (128 + SIGKILL).
    require(probe.returncode == 137 and probe.stdout == b"ready\n",
            "forced teardown did not expire the abandoned process tree")


def abandonment_probe():
    # Run the same external watchdog as the suite with a short deadline.
    # A grandchild holds the pipe open. EOF proves the whole namespace exited.
    child = "import signal,time; signal.signal(signal.SIGTERM,signal.SIG_IGN); print('ready',flush=True); time.sleep(60)"
    parent = "import subprocess,sys; subprocess.run([sys.executable,'-c',sys.argv[1]],check=True)"
    cmd = sandbox() + watchdog(2) + ["-c", parent, child]
    probe = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, timeout=8)
    verify_expiry(probe)
    print("supervisor timeout reaped the abandoned process tree", flush=True)


def main():
    tests = binaries()
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    abandonment_probe()
    cmd = sandbox() + ["--ro-bind", str(Path(__file__).resolve()), "/run-tests.py"]
    for name, executable in tests.items():
        cmd.extend(["--ro-bind", executable, "/suite/" + name])
    cmd += watchdog(BUDGET) + ["/run-tests.py", "--inside"]
    subprocess.run(cmd, check=True, timeout=BUDGET + 5, stdin=subprocess.DEVNULL)


if __name__ == "__main__":
    if sys.argv[1:] == ["--inside"]:
        boundary()
        first = Path("/suite/isolation")
        for binary in [first, *sorted(set(first.parent.iterdir()) - {first})]:
            subprocess.run([binary], check=True)
    else:
        main()
