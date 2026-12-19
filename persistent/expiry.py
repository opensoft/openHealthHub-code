"""Separate real-time destruction and supervisor loss drills on disposable targets."""
import json
import os
from pathlib import Path
import selectors
import subprocess
import sys
import time
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from persistent import qualify as q
from persistent.endurance import DAY, elapsed, number
from persistent.guardian import engine, subject
from persistent.qualification import require
from persistent.retention import Copies

DATA, EXPORT = 4000, 7000
NAMES = ["backup","credential","export","key","ledger","replica","restore"]


def lifetime(name, born, duration):
    maximum = 30*DAY if name == "export" else DAY
    require(name in NAMES and number(born) and number(duration) and 0 < duration <= maximum)
    return born+duration


def inventory(born, copied, restored, *, abandonment=False):
    book = Copies()
    for name in ("ledger","key","credential","export"):
        book.create(name, born)
        # The loss drills have a separate, earlier hard container cutoff.
        limit = EXPORT if name == "export" else DATA
        if abandonment:
            limit = 30000
        book.limits[name] = lifetime(name, born, limit)
    book.copy("ledger","backup",copied)
    book.copy("backup","replica",copied)
    book.copy("replica","restore",restored)
    return book


def verify(born, observed, names, final):
    require(type(final) is bool and names == ([] if final else ["export"]))
    due = born+(EXPORT if final else DATA)
    require(number(observed) and due <= observed < due+1000)


def ceased(status, present, missing_id, born, end):
    require(status == 137 and present is False and missing_id is True
            and number(born) and number(end) and born < end < born+30000)


# A second process inspects the actual directory. No credentials, clinical
# payloads or exported identifiers. All copies share the first (earliest) birth.
PROBE = """
import json, os, sys, time
clock = lambda: time.clock_gettime_ns(time.CLOCK_BOOTTIME)//1000000
root = Path('/tmp/expiry')
root.mkdir(mode=0o700)
born = clock()
for name in ('key','credential','ledger'):
    (root/name).write_bytes(os.urandom(32))
(root/'export').write_text('count=1')
time.sleep(.1)
copied = clock()
for name in ('backup','replica'):
    (root/name).write_bytes((root/'ledger').read_bytes())
time.sleep(.1)
restored = clock()
(root/'restore').write_bytes((root/'replica').read_bytes())
print(json.dumps([born,copied,restored]),flush=True)
for offset in limits:
    while clock() < born+offset-400:
        time.sleep(.01)
    for path in root.iterdir():
        if path.name != 'export' or offset == limits[-1]:
            path.unlink()
    if clock() > born+offset:
        raise ValueError('late destruction')
if not limits:
    time.sleep(40)
else:
    assert sys.stdin.readline() == 'close\\n'
"""


def files(identity):
    code = ("from pathlib import Path; p=Path('/tmp/expiry'); "
            "print(' '.join(sorted(x.name for x in p.iterdir())))")
    return engine("exec", identity, "python3", "-IB", "-c", code).decode().split()


def finish_probe(proc):
    require(proc.stdin.write(b"close\n") == 6)
    proc.stdin.close()
    require(proc.wait(timeout=3) == 0)


def bounded_line(stream, limit, deadline, stop=None, *, clock=q.observed_ms):
    """Require a complete, bounded record on the original elapsed deadline."""
    data = bytearray()
    with selectors.DefaultSelector() as selector:
        selector.register(stream, selectors.EVENT_READ)
        while len(data) < limit:
            remaining = deadline-clock()
            require(remaining > 0)
            # A beat can take four seconds. Never start one in the final tail.
            if stop and remaining > 4000:
                stop.beat(elapsed()+5000)
                remaining = deadline-clock()
                require(remaining > 0)
            if not selector.select(min(.4, remaining/1000)):
                continue
            chunk = os.read(stream.fileno(), limit-len(data))
            require(chunk and clock() < deadline)
            data.extend(chunk)
            if b"\n" in chunk:
                require(data.count(b"\n") == 1 and data.endswith(b"\n"))
                return bytes(data)
    raise ValueError("incomplete observation")


def observe_expiry(stop, identity, born, limits):
    for final,offset in enumerate(limits):
        due = born+offset
        while elapsed() < due:
            time.sleep(.02)
        remaining = files(identity)
        verify(born, elapsed(), remaining, bool(final))
        stop.beat(elapsed()+5000)


def drill(head, mode):
    require(mode in ("normal","disconnect","silence"))
    name = "ohh-015-writer-"+uuid4().hex
    limits = [DATA, EXPORT] if mode == "normal" else []
    script = q.target_code(head) + f"limits={limits!r}\n" + PROBE
    start = elapsed()
    with q.Guardian() as stop, q.sites.pool() as active:
        stop.arm("ohh-015-"+uuid4().hex, name)
        proc = active[name] = subprocess.Popen(q.command(name, 35, script), bufsize=0,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        born,copied,restored = json.loads(bounded_line(proc.stdout, 128, start+20000, stop, clock=elapsed))
        book = inventory(born,copied,restored,abandonment=not limits)
        require(start <= born < copied < restored <= elapsed())
        row, = json.loads(engine("container","inspect",name))
        identity = subject(name,"sha256:"+q.sandbox.IMAGES["target"],row)
        require(row["State"]["Running"] and files(identity) == NAMES and elapsed() < born+DATA)
        stop.beat(elapsed()+5000)
        if limits:
            observe_expiry(stop, identity, born, limits)
            finish_probe(proc)
            q.sites.launcher.removed(name)
            stop.trip()
        else:
            if mode == "disconnect":
                stop.channel.close()
            require(stop.process.wait(timeout=14) == 1)
            require(proc.wait(timeout=4) == 137)
            q.sites.launcher.removed(name)
        missing = identity not in engine("ps","-aq","--no-trunc").decode().split()
        present = q.sites.launcher.listed(name)
        if limits:
            require(missing and not present)
        else:
            ceased(proc.returncode,present,missing,born,elapsed())
            book.close(elapsed(), 0, lambda _: missing and not present)
        if limits:
            require(all(book.deadline(k) == born+(EXPORT if k == "export" else DATA) for k in NAMES))
    return elapsed()-start


def check(head):
    for mode in ("normal","disconnect","silence"):
        print("Independent expiry drill",mode,drill(head,mode),"ms",flush=True)
