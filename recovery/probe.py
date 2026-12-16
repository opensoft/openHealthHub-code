"""Disposable black-box test driver, separate from the installed executable."""
from contextlib import contextmanager
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import select
import subprocess as sp
import tempfile
import time
import uuid

RUNNER = Path("/suite/recovery")
ROLES = ("editor", "source", "destination", "approver", "operator", "worker", "auditor", "direct",
         "pause")
PRIVATE = Path(__file__).absolute().parent
DATA = PRIVATE / "data"
SOCKET = PRIVATE / "socket"
PSQL = ("psql", "-XAtq", "-v", "ON_ERROR_STOP=1", "-h", str(SOCKET), "-d", "postgres")
ARGS = ("-o", f"-k {SOCKET} -h '' -c log_min_messages=fatal "
        "-c log_min_error_statement=panic -c shared_buffers=16MB", "-l", "/dev/null")


def check(ok):
    if not ok:
        raise AssertionError("recovery requirement failed")


def execute(*args):
    return sp.check_output(args, timeout=15, stderr=sp.DEVNULL).decode().strip()


def pg(verb):
    options = ARGS if verb == "start" else ("-m", "fast")
    execute("pg_ctl", "-D", DATA, *options, "-w", verb)


def database():
    os.umask(0o077)
    check(PRIVATE.resolve() == PRIVATE and PRIVATE.stat().st_uid == os.geteuid())
    check(PRIVATE.stat().st_mode & 0o777 == 0o700)
    SOCKET.mkdir(mode=0o700)
    execute("initdb", "-D", DATA, "--auth-local=peer", "--auth-host=reject",
            "--no-locale", "-E", "UTF8")
    pg("start")


def sql(query):
    return execute(*PSQL, "-c", query)


def ident():
    return str(uuid.uuid4())


def new_route():
    return {**{key + "_id": ident() for key in ("tenant", "route", "source", "destination", "link")},
            "profile": "openchart-billing-v1", "purpose": "billing",
            "facts_pin": "716d24015cb1a25455241f54681435ee1b79bad0bc028c3438e1710b4317da73",
            "link_pin": "82d87592de7101a5aa0ac4a4c926a4c5ebced906f48508ca4961685905f600a3",
            "mapping_pin": "b29b3169874e0e5a372c8af6e90874ef360c635d81a443667d8891a5ee01168b"}


def item(binding):
    encounter = ident()
    change = {"type": "final", "targets": [{"kind": "Encounter", "ref": encounter, "version": 1}]}
    return {"sequence": 1, "event": dict(binding, encounter_ref=encounter, message_id=ident(),
                                         source_event_id=ident(), delivery_id=ident(), change=change)}


def encoded(data):
    return json.dumps(data, separators=(",", ":"), sort_keys=True).encode()


def receipt(job):
    event = job["event"]
    action = {"final": "read_final_facts", "correction": "read_corrected_facts",
              "withdrawal": "review_withdrawal"}[event["change"]["type"]]
    return {"route_id": event["route_id"], "recipient_id": event["destination_id"],
            "delivery_id": event["delivery_id"], "action": action,
            "event_sha256": hashlib.sha256(encoded(event)).hexdigest(), "status": "accepted"}


def signature(key, message):
    return hmac.digest(bytes(key), message, "sha256").hex()


def read(proc):
    check(select.select([proc.stdout], [], [], 8)[0])
    raw = proc.stdout.readline(65536)
    check(raw.endswith(b"\n"))
    return json.loads(raw)


def send(proc, body):
    proc.stdin.write(encoded(body) + b"\n")
    proc.stdin.flush()


class Service:
    def __init__(self, binding):
        self.binding = binding
        self.proc = None
        self.keys = {name: list(secrets.token_bytes(32)) for name in ROLES}
        self.boot = {"binding": binding, "secret": list(secrets.token_bytes(32)), "principals": self.keys}
        self.unavailable = None
        self.folder = tempfile.TemporaryDirectory(dir=PRIVATE)
        self.origin = Path.cwd()
        os.chdir(self.folder.name)

    def provision(self):
        self.open("init")

    def activate(self):
        self.ok("editor", "draft")
        for name in ("source", "destination"):
            self.ok(name, "grant")
        self.ok("approver", "publish")

    def close(self):
        self.stop()
        os.chdir(self.origin)
        self.folder.cleanup()
        sql("DROP TABLE IF EXISTS recovery")

    def stop(self):
        if self.proc is not None:
            with self.proc:
                self.proc.kill()
                self.proc.wait(timeout=4)
            self.proc = None

    def restart(self):
        self.stop()
        self.open()

    def reopens(self, mode="open"):
        try:
            self.open(mode)
        except (BrokenPipeError, AssertionError):
            check(self.proc.wait(timeout=4) != 0)
            self.stop()
            return False
        return True

    def open(self, mode="open"):
        check(self.proc is None)
        self.proc = sp.Popen([RUNNER, mode], stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.DEVNULL)
        send(self.proc, self.boot)
        check(self.observe()["result"] == "ready")

    def observe(self):
        row = read(self.proc)
        self.revision = row["revision"]
        self.generation = row["generation"]
        self.challenge = row["challenge"]
        return row

    def responsive(self):
        try:
            return self.status()["result"] == "ok"
        except (BrokenPipeError, AssertionError):
            return False

    def status(self):
        return self.call("auditor", "status")

    def credential(self, actor):
        key = bytes(self.keys[actor])
        if self.generation == 1:
            return key
        material = b"rotate/"+self.generation.to_bytes(8, "big")+key
        return hmac.digest(bytes(self.boot["secret"]), material, "sha256")

    def envelope(self, actor, op, **kwargs):
        payload = encoded({"generation": self.generation, "revision": self.revision,
                           "challenge": self.challenge, "command": {"op": op, **kwargs}})
        current = [signature(self.credential(k), b"current/" + payload)
                   if k != self.unavailable else "" for k in ("source", "destination", "pause")]
        return {"payload": payload.decode(), "signature": signature(self.credential(actor), payload),
                "current": current}

    def submit(self, actor, op, **kwargs):
        send(self.proc, self.envelope(actor, op, **kwargs))

    def call(self, actor, op, **kwargs):
        self.submit(actor, op, **kwargs)
        return self.observe()

    def ok(self, actor, op, **kwargs):
        row = self.call(actor, op, **kwargs)
        check(row["result"] == "ok")
        return row

    def denied(self, actor, op, **kwargs):
        check(self.call(actor, op, **kwargs)["result"] == "denied")

    def committed(self):
        return int(sql("SELECT revision FROM recovery"))

    @contextmanager
    def block_write(self):
        with sp.Popen(PSQL, stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.DEVNULL) as lock:
            try:
                lock.stdin.write(b"BEGIN; LOCK TABLE recovery IN SHARE MODE; SELECT 1;\n")
                lock.stdin.flush()
                check(read(lock) == 1)
                yield
            finally:
                lock.kill()

    def wait_for_writer(self):
        query = ("SELECT count(*) FROM pg_locks WHERE relation='recovery'::regclass "
                 "AND mode='RowExclusiveLock' AND NOT granted")
        self.until(lambda: sql(query) == "1")

    def stop_before_reply(self, actor, op, **fields):
        # Fill the real response pipe with a known marker. Even a fast
        # database cannot race a partial acknowledgement past this barrier.
        import fcntl
        proc = self.proc
        size = fcntl.fcntl(proc.stdout, fcntl.F_GETPIPE_SZ)
        marker = b"!" * size
        with open(f"/proc/{proc.pid}/fd/1", "wb", buffering=0) as writer:
            os.set_blocking(writer.fileno(), False)
            check(writer.write(marker) == size)
        self.submit(actor, op, **fields)
        self.wait_for_commit(self.revision+1)
        proc.kill()
        proc.wait(timeout=4)
        check(proc.stdout.read(size+1) == marker)
        self.stop()

    def wait_for_commit(self, revision):
        self.until(lambda: self.committed() == revision)

    @staticmethod
    def until(condition):
        deadline = time.monotonic() + 5
        while not condition():
            check(time.monotonic() < deadline)
            time.sleep(0.02)
