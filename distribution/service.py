"""One isolated cluster, one authenticated service and a private duplex pipe."""
from contextlib import contextmanager
from dataclasses import dataclass
import json
import os
from pathlib import Path
import platform
import re
import socket
import signal
import time
import stat
import subprocess
import sys

import seal
from seal import require


def socket_endpoint(work):
    return work/"source"/"socket"


ROOT = Path("/run/openhealthhub")
SOCKET = socket_endpoint(Path.cwd())
PG = Path("/usr/lib/postgresql/15/bin")
PG_TOOLS = ("postgres", "psql", "pg_ctl", "initdb")
TOOLS = {name: PG/name for name in PG_TOOLS} | {
    "openssl": Path(seal.OPENSSL), "python3": Path("/usr/local/bin/python3"),
    "libseccomp": Path("/usr/lib/x86_64-linux-gnu/libseccomp.so.2")}
DEPENDENCIES = {
    "packages": "58791a45165dad7bf31b5453f01808b69222e4e3dfb5e8b73221e5327622ab96",
    "libseccomp": "df79d556924ecb71a946482802a0a0d584c30a7a25e564eccf19b7b72996bbbe",
    "postgres": "4d22e86a2fe2e869b2d16e8e050d540f7a8506dee5ae6ed40a55f51646a4420d",
    "psql": "a1a88af404a5780be42feac5407e705bc665fa70a02de68c029222702793d925",
    "pg_ctl": "7fdcf20418124116a569ad6b31b7b0c2cfc45833c9f680c0d9497254ca56be68",
    "initdb": "cd7256448c9943220bca65e19132b9d666968c16df02ed9d109fe2c29889f5d6",
    "openssl": "66521161cfad981e189bbc746560e0cc71a141b3765b3fe3658704d877c6ad7d",
    "python3": "4dbf3143240288fb2170257ffaa7bd030cdda5d2703d1f5f30b627042267e2e3",
}
POLICY = {"mode": "private-pipe", "start": [seal.BINARY, "open"],
          "initialize": [seal.BINARY, "init"], "restart": "explicit",
          "watchdog": 600, "database": "private-postgres-15"}
MISSING = "prerequisite"
UNSAFE = "isolation"
CHILD_ENV = {"HOME": str(ROOT), "PATH": f"{PG}:/usr/bin:/bin", "LANG": "C"}
MAX_FRAME = 4194304


def checked(*args):
    return subprocess.check_output(args, timeout=18, stdin=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL, env=CHILD_ENV)


def verify_inventory(actual, peers):
    require(actual == DEPENDENCIES and peers == seal.INPUTS, MISSING)


def prerequisites(peers):
    try:
        observed = {name: seal.digest_of(path.read_bytes()) for name, path in TOOLS.items()}
        observed["packages"] = seal.digest_of(checked("/usr/bin/dpkg-query", "-W"))
    except (OSError, subprocess.SubprocessError):
        raise seal.Refusal(MISSING) from None
    verify_inventory(observed, peers)


def isolation():
    require(platform.machine() == "x86_64" and sys.version_info[:3] == (3, 12, 16)
            and Path("/etc/debian_version").read_text().strip() == "12.15", MISSING)
    require(os.getuid() == os.getgid() == 65534 and ROOT.resolve() == ROOT and ROOT.is_mount()
            and ROOT.stat().st_uid == os.getuid() and stat.S_IMODE(ROOT.stat().st_mode) == 0o700,
            UNSAFE)
    require(os.statvfs("/").f_flag & os.ST_RDONLY and
            os.statvfs(Path.cwd()).f_flag & os.ST_NOEXEC and
            Path.cwd().is_mount() and Path.cwd().stat().st_uid == os.getuid() and
            stat.S_IMODE(Path.cwd().stat().st_mode) == 0o700 and
            not os.statvfs(ROOT).f_flag & os.ST_NOEXEC, UNSAFE)
    require({name for _, name in socket.if_nameindex()} == {"lo"}, UNSAFE)
    require(Path("/proc/1/cmdline").read_bytes().split(b"\0") ==
            [b"timeout", b"-s", b"KILL", b"600", b"sleep", b"630", b""], UNSAFE)
    require("NoNewPrivs:\t1" in Path("/proc/self/status").read_text(), UNSAFE)
    for name, bound in (("pids.max", 256), ("memory.max", 768 << 20), ("memory.swap.max", 0)):
        require(int((Path("/sys/fs/cgroup")/name).read_text()) == bound, UNSAFE)
    mounts = [line.split() for line in Path("/proc/self/mountinfo").read_text().splitlines()]
    own = [fields for fields in mounts if Path(fields[4]).is_relative_to(ROOT)]
    require(len(own) == 1 and own[0][4] == str(ROOT) and "tmpfs" in own[0] and
            {"rw", "nodev", "nosuid"} <= set(own[0][5].split(",")), UNSAFE)
    return target_identity(socket.gethostname())


def target_identity(host):
    require(re.fullmatch("ohh-[0-9a-f]{32}", host), UNSAFE)
    names = [os.readlink("/proc/self/ns/"+k) for k in ("net", "pid", "mnt", "ipc")]
    return seal.digest_of(seal.encode([host, *names]))


def disabled(row):
    expected = {"result": "ready", "revision": 0, "generation": 1, "path": "paused",
                "jobs": 0, "receipts": 0, "decisions": 0, "retired": False}
    require(all(seal.encode(row.get(k)) == seal.encode(v) for k, v in expected.items()), "initial")


def wait_ready(process):
    deadline = time.monotonic() + 12
    while process.poll() is None and time.monotonic() < deadline:
        try:
            reply = checked(PG/"psql", "-XAtq", "-h", SOCKET, "-d", "postgres",
                            "-c", "SELECT current_setting('listen_addresses') = ''")
            require(reply.strip() == b"t", "storage")
            return
        except subprocess.CalledProcessError:
            time.sleep(0.1)
    raise seal.Refusal("storage")


@contextmanager
def socket_alias(home):
    # The 011 binary has one compiled socket address in the private work mount.
    SOCKET.parent.mkdir(mode=0o700)
    try:
        SOCKET.symlink_to(home/"socket", target_is_directory=True)
        try:
            yield
        finally:
            SOCKET.unlink()
    finally:
        SOCKET.parent.rmdir()


@contextmanager
def database(home, fresh):
    data = home/"data"
    if fresh:
        checked(PG/"initdb", "-D", data, "--auth-local=peer", "--auth-host=reject",
                "--no-locale", "-E", "UTF8")
    require(data.is_dir() and data.resolve() == data, "storage")
    command = [PG/"postgres", "-D", data, "-k", home/"socket", "-h", "",
               "-c", "unix_socket_permissions=0700", "-c", "shared_buffers=16MB",
               "-c", "log_min_messages=fatal", "-c", "log_min_error_statement=panic"]
    with socket_alias(home), subprocess.Popen(command, env=CHILD_ENV, stdin=subprocess.DEVNULL,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as server:
        try:
            wait_ready(server)
            yield
        finally:
            server.send_signal(signal.SIGINT)
            try:
                require(server.wait(timeout=12) == 0, "storage")
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait()
                raise


def read(process):
    line = process.stdout.readline(65536)
    require(line.endswith(b"\n"), "service")
    return json.loads(line)


@contextmanager
def service(home, selection, fresh):
    mode = "initialize" if fresh else "start"
    binary, operation = POLICY[mode]
    with subprocess.Popen([home/"release"/binary, operation], cwd=home/"journal", env=CHILD_ENV,
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as proc:
        try:
            proc.stdin.write(seal.encode(selection.boot)+b"\n")
            proc.stdin.flush()
            ready = read(proc)
            require(ready.get("result") == "ready", "service")
            yield proc, ready
        finally:
            proc.stdin.close()
            try:
                require(proc.wait(timeout=4) == 0, "shutdown")
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                raise seal.Refusal("shutdown") from None


CATALOG = """WITH heap AS (SELECT oid, reltoastrelid FROM pg_class WHERE oid='public.recovery'::regclass),
storage AS (SELECT oid FROM heap UNION SELECT reltoastrelid FROM heap),
owned AS (SELECT oid FROM storage UNION SELECT indexrelid FROM pg_index JOIN storage ON indrelid = storage.oid)
SELECT oid, pg_relation_filepath(oid), pg_relation_size(oid), pg_relation_size(oid,'fsm'), pg_relation_size(oid,'vm') FROM owned ORDER BY oid"""


@dataclass(frozen=True)
class Replaced:
    removed: dict
    created: dict


def relations():
    rows = checked(PG/"psql", "-XAtq", "-h", SOCKET, "-d", "postgres", "-c", CATALOG)
    result = {}
    paths = set()
    require(len(rows) < 1024 and len(rows.splitlines()) == 4, "storage")
    for row in rows.splitlines():
        fields = re.fullmatch(rb"(\d{1,10})\|(base/\d{1,10}/\d{1,10})\|(\d{1,9})\|(\d{1,9})\|(\d{1,9})", row)
        require(fields, "storage")
        oid = int(fields[1])
        path = fields[2].decode("ascii")
        require(oid > 0 and oid not in result and path not in paths, "storage")
        paths.add(path)
        result[oid] = {path: int(fields[3])}
        for index, suffix in ((4, "_fsm"), (5, "_vm")):
            if int(fields[index]):
                result[oid][path+suffix] = int(fields[index])
        require(all(size <= 448 << 20 and size % 8192 == 0 for size in result[oid].values()), "storage")
    return result


def changed_relations(before, after, restored):
    require(restored and before.keys() == after.keys() and len(before) == 4, "storage")
    removed = {name: size for files in before.values() for name, size in files.items()}
    created = {name: size for files in after.values() for name, size in files.items()}
    require(removed.keys().isdisjoint(created), "storage")
    return Replaced(removed, created)


def overflow_map():
    # The first large committed state can allocate a PostgreSQL TOAST free-space map.
    query = ("SELECT pg_relation_filepath(reltoastrelid), pg_relation_size(reltoastrelid, 'fsm') "
             "FROM pg_class WHERE oid = 'public.recovery'::regclass")
    row = checked(PG/"psql", "-XAtq", "-h", SOCKET, "-d", "postgres", "-c", query)
    fields = re.fullmatch(rb"(base/\d{1,10}/\d{1,10})\|(\d{1,9})\n?", row)
    require(fields, "storage")
    size = int(fields[2])
    require(size <= 448 << 20 and size % 8192 == 0, "storage")
    return {fields[1].decode("ascii")+"_fsm": size} if size else {}


def track_copies(expected, line, reply):
    if reply["result"] != "ok":
        return False
    operation = json.loads(json.loads(line)["payload"])["command"]["op"]
    if operation == "backup":
        expected["checkpoint"] = expected["witness"]
    elif operation == "restore":
        expected["restored"] = expected["checkpoint"]
        return True
    return False


def witness():
    query = "SELECT encode(sha256(body),'hex') FROM public.recovery WHERE singleton"
    row = checked(PG/"psql", "-XAtq", "-h", SOCKET, "-d", "postgres", "-c", query)
    require(re.fullmatch(rb"[a-f0-9]{64}\n", row), "storage")
    return row.strip().decode("ascii")


def supervise(home, selection, expected, inventory):
    with database(home, False), service(home, selection, False) as (proc, ready):
        initial = relations()
        restored = False
        seal.emit(ready)
        while line := sys.stdin.buffer.readline(MAX_FRAME):
            require(line.endswith(b"\n"), "protocol")
            require(inventory() == expected, "ownership")
            proc.stdin.write(line)
            proc.stdin.flush()
            reply = read(proc)
            restored = track_copies(expected, line, reply) or restored
            if reply["revision"] != ready["revision"]:
                expected["witness"] = witness()
            ready = reply
            seal.emit(reply)
        require(expected["witness"] == witness(), "storage")
        return changed_relations(initial, relations(), restored) if restored else overflow_map()
