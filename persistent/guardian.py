"""Independent stop-only process for a single disposable 015 cohort."""
import json
from pathlib import Path
import re
import select
from concurrent.futures import ThreadPoolExecutor
from functools import partial
import socket
import subprocess
import sys
import threading
import time

if __name__ == "__main__":
    sys.path[:0] = [str(Path(__file__).resolve().parents[1])]
from persistent.qualification import Inventory, Watchdog, require
from persistent.endurance import elapsed


def subject(tag, image, row):
    require(re.fullmatch(r"ohh-015-(writer-[a-f0-9]{32}|[a-f0-9]{32}-(approval|[012]-(chart|practice)))", tag))
    config = row["HostConfig"]
    require(row["Name"] == "/"+tag and row["Image"] == image and row["Config"]["Labels"].get("ohh.007") == tag
            and config.get("NetworkMode") == "none" and config.get("AutoRemove") is True
            and config.get("ReadonlyRootfs") is True and re.fullmatch("[a-f0-9]{64}", row["Id"]))
    return row["Id"]


def engine(*args):
    return subprocess.check_output(["docker", *args], timeout=2, stderr=subprocess.DEVNULL)


def inspect_until(pipe, deadline, inspect):
    """Keep loss detection on the watch thread, even during a slow engine query."""
    require(elapsed() < deadline)
    pool = ThreadPoolExecutor(max_workers=1)
    try:
        task = pool.submit(inspect)
        while not task.done():
            remaining = deadline-elapsed()
            require(remaining > 0 and not select.select([pipe], [], [], min(.05, remaining/1000))[0])
        require(elapsed() < deadline)
        return task.result()
    finally:
        pool.shutdown(wait=False, cancel_futures=True)


class Targets:
    def __init__(self):
        self.names = {}
        self.seen = {}

    def present(self, candidates=None):
        targets = self.names if candidates is None else candidates
        if not targets:
            return []
        names = "|".join(sorted(targets))
        live = engine("ps", "-aq", "--no-trunc", "--filter", "name=^/("+names+")$")
        return live.decode().split()

    def arm(self, group, writer, build, site):
        require(not self.names)
        self.book = Inventory()
        self.book.start(group, writer, elapsed())
        candidates = {name: build if name == writer else site for name in self.book.names}
        require(not self.present(candidates))
        self.names = candidates

    def observe(self, approval, deadline):
        require(self.names and type(approval) is bool and len(self.seen) == (0 if approval else 1))
        expected = {n for n in self.names if n.endswith("-approval") == approval}
        # Approval waits on its first file transfer. The writer waits on its package.
        # Inspect before either receives input, including the complete site population.
        for _ in range(20):
            require(elapsed() < deadline)
            ids = self.present()
            if len(ids) == len(expected):
                rows = json.loads(engine("container", "inspect", *ids))
                if all(row["State"]["Running"] for row in rows):
                    found = {}
                    for row in rows:
                        name = row["Name"][1:]
                        require(name in expected and name not in found)
                        found[name] = subject(name, self.names[name], row)
                    require(expected == found.keys())
                    return found
            time.sleep(.06)
        raise ValueError("population unconfirmed")

    def confirm(self):
        require(self.names and self.seen.keys() == self.names.keys() and not self.present())
        require(len(set(self.seen.values())) == 8)
        remaining = engine("ps", "-aq", "--no-trunc").decode().split()
        require(set(remaining).isdisjoint(self.seen.values()))
        self.book.check(self.seen, elapsed(), True, True)
        self.names.clear()
        self.seen.clear()

    def stop_one(self, identity):
        require(re.fullmatch("[a-f0-9]{64}", identity))
        try:
            row, = json.loads(engine("container", "inspect", identity))
            name = row["Name"][1:]
            require(name in self.names and subject(name, self.names[name], row) == identity)
            require(self.seen.get(name, identity) == identity)
            if row["State"]["Running"]:
                engine("kill", identity)
        except subprocess.CalledProcessError:
            require(identity not in self.present())

    def stop(self):
        # One unavailable site cannot prevent attempts on all the other subjects.
        failed = False
        try:
            targets = self.present()
        except (OSError, subprocess.SubprocessError):
            targets = list(self.seen.values())
            failed = True
        with ThreadPoolExecutor(max_workers=8) as pool:
            stops = [pool.submit(self.stop_one, identity) for identity in targets]
            for task in stops:
                try:
                    task.result()
                except Exception:
                    failed = True
        for _ in range(20):
            if not self.present():
                require(not failed)
                live = engine("ps", "-aq", "--no-trunc").decode().split()
                require(set(self.seen.values()).isdisjoint(live))
                return
            time.sleep(.2)
        raise ValueError("unconfirmed shutdown")


def serve(pipe, build, site):
    targets = Targets()
    clock = Watchdog(elapsed(), targets.stop)
    try:
        while True:
            pipe.settimeout(max(.001, (clock.deadline-elapsed())/1000))
            raw = pipe.recv(512)
            require(raw)
            clock.poll(elapsed())
            op, *args = json.loads(raw)
            if op == "beat":
                clock.beat(elapsed(), *args)
            elif op == "arm":
                targets.arm(*args, build, site)
            elif op == "observe":
                deadline = clock.deadline
                found = inspect_until(pipe, deadline, partial(targets.observe, *args, deadline))
                targets.seen.update(found)
            elif op == "confirm":
                targets.confirm()
            elif op == "trip":
                targets.stop()
            else:
                require(op in ("quiet", "close") and not targets.names)
            clock.poll(elapsed())
            pipe.send(b"ok")
            if op in ("trip", "close"):
                return
    finally:
        if targets.names:
            targets.stop()


class Guardian:
    def __init__(self):
        from installed import run as sites
        import sandbox
        self.lock = threading.Lock()
        self.channel, other = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self.channel.settimeout(4)
        self.done = False
        with other:
            self.process = subprocess.Popen(
                [sys.executable, "-IB", str(Path(__file__).resolve()), str(other.fileno()),
                 "sha256:"+sandbox.IMAGES["target"], sites.IMAGE],
                pass_fds=(other.fileno(),), stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def __enter__(self):
        return self

    def __exit__(self, *unused):
        try:
            if not self.done and self.process.poll() is None and self.channel.fileno() >= 0:
                self.trip()
        finally:
            self.channel.close()
            self.process.wait(timeout=45)

    def send(self, *args):
        with self.lock:
            try:
                require(not self.done and self.process.poll() is None)
                self.channel.send(json.dumps(args).encode())
                require(self.channel.recv(8) == b"ok")
                return True
            except OSError:
                self.channel.close()
                raise ValueError("independent stop unavailable") from None

    def beat(self, deadline):
        return self.send("beat", deadline)

    def arm(self, group, writer):
        return self.send("arm", group, writer)

    def observe(self, approval):
        return self.send("observe", approval)

    def confirm(self):
        return self.send("confirm")

    def quiet(self):
        return self.send("quiet")

    def trip(self):
        if not self.done:
            try:
                self.send("trip")
            finally:
                self.channel.close()
                self.done = True
            require(self.process.wait(timeout=45) == 0)

    def close(self):
        self.send("close")
        self.done = True
        return self.process.wait(timeout=5) == 0


if __name__ == "__main__":
    try:
        with socket.socket(fileno=int(sys.argv[1])) as channel:
            serve(channel, *sys.argv[2:])
    except Exception:
        raise SystemExit(1) from None
