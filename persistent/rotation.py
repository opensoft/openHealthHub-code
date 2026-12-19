"""One autonomous synthetic timeline, serialized authority and bounded peer sets."""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import json
import os
import re
import select
import time
from pathlib import Path
import subprocess
import sys
import threading
from unittest.mock import patch
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from persistent import expiry, trial
from persistent.trial import (Control, Holders, Schedule, Warm, capacity, digest, elapsed,
                              live_sites, now, peak, q, require, summary, supervised_io)


TRUST = ("key", "link_key", "mapping_key", "chart_signer", "practice_signer")


def distinct(seen, rows):
    values = {digest(row[k]) for row in rows for k in TRUST}
    require(len(rows) == 3 and len(values) == 15 and seen.isdisjoint(values))
    seen.update(values)


def abort(stop, primary):
    try:
        stop.trip()
    except BaseException as secondary:
        raise BaseExceptionGroup("qualification and stop failed", [primary, secondary]) from None
    raise primary


class Journal:
    """Private observer channel. Each nonce causes a new independent psql session."""
    script = "import re, subprocess, sys\nsql = " + repr(q.journal_query()) + """
for request in sys.stdin.buffer:
    if not re.fullmatch(rb'[a-f0-9]{32}\\n',request):
        raise ValueError("invalid challenge")
    result = subprocess.run(["/usr/lib/postgresql/15/bin/psql","-XAtq","-h",
        "/tmp/source/socket","-d","postgres","-v","ON_ERROR_STOP=1","-c",sql],
        check=True, capture_output=True, timeout=4)
    if result.stderr or not re.fullmatch(rb'[a-f0-9]{64}\\n',result.stdout):
        raise ValueError("no exclusive journal")
    sys.stdout.buffer.write(request[:-1]+result.stdout)
    sys.stdout.buffer.flush()
"""

    def __init__(self, target):
        require(type(target) is str and re.fullmatch("ohh-015-writer-[a-f0-9]{32}",target))
        self.target = target
        self.failed = False
        self.process = None

    def read(self, challenge):
        p = self.process
        require(p is not None and p.poll() is None)
        require(p.stdin.write(challenge+b"\n") == len(challenge)+1)
        deadline = time.monotonic()+4
        frame = b""
        while len(frame) < 97:
            left = deadline-time.monotonic()
            require(left > 0 and select.select([p.stdout],[],[],left)[0])
            chunk = os.read(p.stdout.fileno(),97-len(frame))
            require(chunk)
            frame += chunk
        require(time.monotonic() < deadline)
        return frame

    def verify(self, target, checkpoint):
        require(not self.failed)
        self.failed = True
        require(target == self.target)
        challenge = uuid4().hex.encode()
        answer = self.read(challenge)
        require(len(answer) == 97 and answer[:32] == challenge and answer.endswith(b"\n")
                and q.sealed_journal(checkpoint,0,answer[32:-1]))
        self.failed = False
        return True

    def open(self):
        require(self.process is None)
        self.process = subprocess.Popen(["docker","exec","-i",self.target,"python3","-IBu",
            "-c",self.script],stdin=subprocess.PIPE,stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,bufsize=0)

    def close(self):
        if self.process is None:
            return
        proc, self.process = self.process, None
        try:
            proc.stdin.close()
            require(proc.wait(timeout=4) == 0 and proc.stdout.read(1) == b"")
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=4)
            proc.stdout.close()


class Terminal:
    """Attach while paused. Sample each cgroup once, on a terminal challenge."""
    script = """
import sys
from pathlib import Path
print("armed",flush=True)
challenge = sys.stdin.buffer.readline(34)
if len(challenge) != 33 or not challenge.endswith(b'\\n'):
    raise ValueError("missing challenge")
root = Path("/sys/fs/cgroup")
events = dict(row.split() for row in (root/"memory.events").read_text().splitlines())
print(challenge[:-1].decode("ascii"),int((root/"memory.peak").read_text()),
      int(events["max"]),int(events["oom"]),flush=True)
"""

    def __init__(self, names):
        require(len(names) == len(set(names)) == 7)
        self.names = names
        self.pipes = {}

    @staticmethod
    def parse(challenge, reply):
        require(re.fullmatch(rb"[a-f0-9]{32} [1-9][0-9]* [0-9]+ [0-9]+\n",reply)
                and reply[:32] == challenge)
        return tuple(map(int,reply.split()[1:]))

    def open(self):
        require(not self.pipes)
        for name in self.names:
            program = "python3" if name.startswith("ohh-015-writer-") else "env/bin/python"
            self.pipes[name] = subprocess.Popen(
                ["docker","exec","-i",name,program,"-IBu","-c",self.script],
                stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,bufsize=0)
        deadline = elapsed()+4000
        for proc in self.pipes.values():
            require(expiry.bounded_line(proc.stdout, 7, deadline) == b"armed\n")

    def read(self, name):
        proc = self.pipes[name]
        nonce = uuid4().hex.encode()
        require(proc.poll() is None)
        reply, errors = proc.communicate(nonce+b"\n",timeout=4)
        require(proc.returncode == 0 and not errors)
        return self.parse(nonce,reply)

    def close(self):
        for proc in self.pipes.values():
            if proc.poll() is None:
                proc.kill()
        for proc in self.pipes.values():
            proc.wait(timeout=4)
            for stream in (proc.stdin,proc.stdout,proc.stderr):
                stream.close()


class Visits:
    """Prepare additional inert encounter identifiers, shared only within a pair."""
    def __init__(self, size):
        require(size in (6, 24))
        self.size = size
        self.pairs = {}

    def expand(self, data):
        if type(data) is not dict or "encounters" not in data or self.size == 6:
            return data
        seed = data["encounters"]
        require(len(set(seed)) == len(seed) == 17)
        link = data["uid"]
        if link not in self.pairs:
            require(len(self.pairs) < 3)
            self.pairs[link] = seed + ["SYN-"+uuid4().hex[:14] for _ in range(self.size-17)]
        row = self.pairs[link]
        require(row[:17] == seed and len(set(row)) == self.size)
        return data | {"encounters":row}


class Turnover:
    """Only a reconciled set and independent disposal can release the next one."""
    def __init__(self, plan):
        self.size = 6 if plan.kind == "trial" else 24
        self.sets = plan.count//self.size
        self.next = 0
        self.owner = self.previous = None
        self.seen = set()
        self.reconciled = False

    def acquire(self, index, peer):
        require(self.owner is None and self.next == index < self.sets and not self.reconciled)
        require(not peer.running and not peer.waiting and peer.pending is None
                and not peer.workers and not peer.tasks)
        identities = {digest(row["link_id"]) for row in peer.bindings}
        identities.update(digest(k.hex()) for k in (peer.signer.public, peer.attestor))
        require(len(identities) == 5 and self.seen.isdisjoint(identities))
        if index:
            key, challenge, signature = self.previous
            require(q.seal.authentic(key, signature, challenge))
            require(not q.seal.authentic(peer.signer.public, signature, challenge))
        self.seen.update(identities)
        self.owner = peer

    def reconcile(self, index, peer, rows):
        require(self.owner is peer and index == self.next and not self.reconciled)
        require(not peer.running and not peer.waiting and peer.pending is None
                and len(rows) == (index+1)*self.size and rows[-1].fenced)
        require(peer.fence_generation == len(peer.workers) == self.size//2
                and len(peer.history) == len(peer.reads) == len(peer.tasks) == self.size
                and peer.meter.backlog == 0 and peer.point and peer.ledgers() == peer.before)
        require(len(set(peer.workers)) == len(peer.workers))
        writers = {digest(k) for k in peer.workers}
        require(self.seen.isdisjoint(writers))
        self.seen.update(writers)
        challenge = bytes.fromhex(digest([index, peer.point, peer.before, peer.generations]))
        sig = peer.signer.sign(challenge)
        require(q.seal.authentic(peer.signer.public, sig, challenge))
        self.previous = peer.signer.public, challenge, sig
        self.reconciled = True

    def release(self, index, removed):
        require(self.owner is not None and self.reconciled and index == self.next and removed is True)
        self.next += 1
        self.reconciled = False
        self.owner = None


def removal(stop):
    require(stop.confirm() is True and stop.close() is True)
    return True


class Segment(Control):
    def __init__(self, series, index, stop):
        self.series, self.index = series, index
        self.label, writer = series.labels[index]
        super().__init__(stop, series.actors, series.candidate, writer)
        self.heads, self.plan = series.heads, series.plan
        self.rows = series.rows
        self.installation = digest(series.labels)
        self.size = series.chain.size
        self.offset = index*self.size
        self.visits = Visits(self.size)
        self.first = True
        self.reader = Journal(writer)
        self.journal = self.reader.verify
        self.inventory = None
        self.high = self.refusals = 0
        self.commits = []

    def live(self):
        return not self.series.cancelled.is_set() and super().live()

    def before(self, request):
        if request.get("operation") == "decide":
            command = json.loads(request["payload"])["command"]
            if command["op"] == "start":
                require(digest(command["worker"]) not in self.series.chain.seen)
        return super().before(request)

    def step(self, index, peer, checkpoint):
        s = self.series
        if not index:
            self.mark("handover")
            self.channels.open()
            self.reader.open()
            require(self.reader.verify(self.writer, checkpoint))
            s.ready[self.index].set()
            if self.index == 0 and self.plan.kind == "trial":
                s.wait(s.ready[1])
            s.wait(s.released[self.index])
            require(self.live() and len(self.rows) == self.offset)
            require(self.inventory and not s.trust.intersection(self.inventory))
            s.trust.update(self.inventory)
            s.chain.acquire(self.index, peer)
            if self.index:
                self.origin = s.origin
                if self.offset*5000 % self.plan.window:
                    self.bound = s.bound
            self.entered = elapsed()
        plan = super().step(index, peer, checkpoint)
        if (self.offset+index)*5000 % self.plan.window == 0:
            s.bound = self.bound
        if not index:
            s.origin = self.origin
        return plan

    def record(self, peer, state):
        require(len(peer.meter.commits) == 1 and sum(peer.meter.commits.values()) == 1)
        self.commits.extend(peer.meter.commits)
        self.high = max(self.high, peer.meter.high)
        self.refusals += peer.meter.refused
        require(self.refusals == 0 and self.high == 1)
        super().record(peer, state)
        row = self.rows[-1]
        require(self.series.identities.isdisjoint(row.identities))
        self.series.identities.update(row.identities)
        if len(self.rows) == self.offset+2:
            # Preserve the entire opening generation for native work. Begin
            # inert preparation only after independent retirement has returned.
            require(row.fenced)
            self.series.opened[self.index].set()

    def terminal_peak(self):
        with ThreadPoolExecutor(max_workers=8) as readers:
            shutdown = readers.submit(self.reader.close)
            self.memory, _ = capacity(readers.map(self.channels.read, self.names))
            shutdown.result()

    def finish(self):
        self.mark("reconcile")
        self.series.chain.reconcile(self.index, self.peer, self.rows)
        self.checked = elapsed()
        if len(self.rows) == self.plan.count:
            super().finish()
        else:
            require(not self.measuring and self.rows[-1].fenced)
            self.terminal_peak()
            self.closed = True
        # Shutdown can overlap the writer's final harness assertions only.
        # Nothing else is activated until BOTH sets of checks are confirmed.
        for proc in self.peer.sites:
            proc.stdin.close()

    def execute(self):
        s = self.series
        s.local.control = self
        sites = q.sites
        with ExitStack() as stack, sites.pool() as active:
            stack.callback(self.reader.close)
            group, bindings = sites.install(active, self.label, s.packages, supervise=True)
            self.names = live_sites(active, group)+[self.writer]
            self.channels = Terminal(self.names)
            stack.callback(self.channels.close)
            self.peer = Warm(group, bindings, stack, self)
            self.peer.names = self.names[:-1]
            self.mark("writer")
            q.exercise(self.peer.test, s.payload, self.heads[-1], self.peer, self, self.writer)
            require(self.closed and self.peer.completed == self.peer.test)
            self.verified = elapsed()
            self.mark("disposal")
            with ThreadPoolExecutor(max_workers=7) as pool:
                list(pool.map(sites.launcher.cleanup, ([(k,p)] for k,p in active.items())))
            require(all(p.returncode == 0 for p in active.values()))
            active.clear()
        require(q.revisions() == self.heads)

    def supervise_set(self):
        s = self.series
        self.stop.arm(self.label, self.writer)
        with ThreadPoolExecutor(max_workers=1) as runner:
            pending = runner.submit(self.execute)
            try:
                self.supervise(pending)
                gone = removal(self.stop)
                end = elapsed()
                require(now() < self.birth+600000)
                s.chain.release(self.index, gone)
                s.results.append({"setup_ms": self.entered-self.start,
                    "teardown_ms": end-self.verified, "transition_ms": end-self.checked,
                    "peak": self.memory, "commits": self.commits, "high": self.high, "refused": self.refusals,
                    "services": self.service, "times": self.times})
                if self.index+1 == s.chain.sets:
                    s.actual = self.actual
                    s.terminal = self.verified-self.actors.origin-self.actual
                s.released[self.index+1].set()
                q.emit_record(self.plan.kind,"set removed", self.index+1,"ms after reconciliation",
                      end-self.checked,flush=True)
            except BaseException as primary:
                s.cancelled.set()
                self.failed = True
                clock = getattr(self, "origin", None)
                q.emit_record("Held",self.plan.kind,"set",self.index+1,self.current_stage,
                      "completed",len(self.rows),"cause",self.fault or getattr(clock,"fault",None),
                      "stage ms",elapsed()-self.stage_start,flush=True)
                abort(self.stop, primary)


def measure_load(rows, plan):
    commits = [second for row in rows for second in row["commits"]]
    require(len(commits) == plan.count and all(type(s) is int and s >= 0 for s in commits))
    require(len(rows) >= 2 and all(r["high"] == 1 and r["refused"] == 0 for r in rows))
    return {"peak_commits_per_second": max(Counter(commits).values()),
                "overlap_upper_bytes": max(a["peak"]+b["peak"] for a,b in zip(rows,rows[1:])),
                "peak_backlog": max(r["high"] for r in rows),"refused": sum(r["refused"] for r in rows)}


class Series:
    def __init__(self, inputs, kind, *, predecessor=None):
        if kind == "simulation":
            require(type(predecessor) is Series and predecessor.plan.kind == "trial"
                    and predecessor.inputs is inputs and predecessor.passed)
            predecessor.passed = False
        self.inputs, self.passed = inputs, False
        self.heads, self.packages, self.payload, self.candidate = inputs
        self.plan = Schedule(kind)
        self.chain = Turnover(self.plan)
        self.trust, self.identities = set(), set()
        self.cancelled = threading.Event()
        self.local = threading.local()
        self.labels = [("ohh-015-"+uuid4().hex,"ohh-015-writer-"+uuid4().hex)
                       for _ in range(self.chain.sets)]
        self.ready, self.opened, self.released = (
            [threading.Event() for _ in range(self.chain.sets+1)] for _ in range(3))
        self.released[0].set()
        self.results, self.rows = [], []
        self.start = elapsed()

    def wait(self, event):
        while not event.wait(.05):
            require(not self.cancelled.is_set() and elapsed()-self.start < 2000000)
            if hasattr(self,"origin"):
                require(elapsed() < self.actors.origin+(len(self.rows)+1)*5000)
        require(not self.cancelled.is_set())

    def launch(self, index):
        try:
            if index and self.plan.kind != "trial":
                self.wait(self.opened[index-1])
            with q.Guardian() as stop:
                Segment(self, index, stop).supervise_set()
        except BaseException:
            self.cancelled.set()
            raise

    def run(self):
        send = q.sites.launcher.send
        check = q.sites.check_sites

        def inventory(rows):
            check(rows)
            q.remember(rows)
            control = self.local.control
            require(control.inventory is None)
            control.inventory = set()
            distinct(control.inventory,rows[::2])

        def witness(proc, value):
            c = self.local.control
            if c.first:
                require(c.stop.observe(True))
                c.first = False
            require(c.live())
            return send(proc, c.visits.expand(value))

        require(q.revisions() == self.heads and not self.results)
        with Holders() as self.actors, q.fixed_uploads(self.heads[-1]), \
             supervised_io(lambda: self.local.control.live()), \
             patch.object(q.sites, "check_sites", inventory), \
             patch.object(q.sites.launcher, "send", witness), \
             ThreadPoolExecutor(max_workers=2) as pool:
            jobs = [pool.submit(self.launch, i) for i in range(self.chain.sets)]
            try:
                for task in jobs:
                    task.result()
                require(not self.cancelled.is_set() and self.chain.next == self.chain.sets)
                require(self.actors.slot == 3 and all(p.poll() == 0 for p in self.actors.children))
            finally:
                self.cancelled.set()
                for task in jobs:
                    task.cancel()
        require(q.revisions() == self.heads)
        rows = self.results
        require(len(rows) == self.chain.sets)
        data = summary(self.plan,self.rows,self.actual,self.released[-1].is_set(),self.chain.owner is None)
        timings = [t for row in rows for t in row["times"]]
        services = [ms for row in rows for ms in row["services"]]
        require(len(timings) == len(services) == self.plan.count)
        data.update(heads=self.heads,candidate=self.candidate,setup_ms=self.actors.origin-self.start,
                    role_inventory_sha256=self.actors.bound["trust"],
                    sets=len(rows),set_transitions_ms=[r["transition_ms"] for r in rows[:-1]],
                    **measure_load(rows,self.plan),
                    peak_set_bytes=max(r["peak"] for r in rows),service_max_ms=max(services),
                    terminal_ms=self.terminal,removal_ms=rows[-1]["teardown_ms"],
                    total_ms=elapsed()-self.start,approvals=self.actors.slot,
                    schedule_ms=5000,decision_limit=64,
                    stale_denials=sum(row.fenced for row in self.rows),
                    modeled_window_seconds=[self.plan.modeled_seconds(x) for x in data["windows_ms"]],
                    timing_ms=interval_timings(self.plan, self.rows, timings))
        self.passed = True
        return data


def interval_timings(plan, rows, timings):
    """Retain only the three actual offsets per interval, never participant identities."""
    require(len(rows) == len(timings) == plan.count)
    for index, (row, stamps) in enumerate(zip(rows, timings)):
        row.check(plan, index)
        require(stamps == [row.sample, row.start, row.finish] and
                all(type(t) is int for t in stamps))
    return timings


def response_timings(rows):
    """Incident, delivery, primary receipt, escalation, backup receipt and clearance."""
    require(type(rows) is list and len(rows) == 3)
    for index, row in enumerate(rows):
        require(type(row) is list and len(row) == 6 and
                all(t is None or type(t) is int for t in row))
        incident, delivery, primary, escalation, backup, clear = row
        require(None not in (incident, delivery, clear) and 0 <= incident <= delivery < 5000
                and 15000 <= clear < 20000)
        if index == 0:
            require(primary is not None and delivery <= primary < 5000
                    and escalation is backup is None)
        else:
            require(primary is None and escalation is not None and 5000 <= escalation < 10000)
            if index == 1:
                require(backup is not None and escalation <= backup < 10000)
            else:
                require(backup is None)
    return rows


def response_results(ids, exceptional):
    methods = ("test_expiry_even_when_poll_is_delayed", "test_proof_crossing_deadline_is_stale",
               "test_backup_failure_survives_two_healthy_observations",
               "test_automated_responsive_and_unavailable_cases")
    q.successes(["persistent.test_response.Responses."+name for name in methods], ids, exceptional)


def qualify(source):
    require(isinstance(source, Path) and source.is_dir())
    heads = q.revisions()
    start = elapsed()
    # Compare individual peer keys across all stages, even during concurrent
    # inert setup. A failover changes the writer on the same installed peers.
    peer_keys = set()
    lock = threading.Lock()
    check = q.sites.check_sites

    def inventory(rows):
        check(rows)
        with lock:
            distinct(peer_keys, rows[::2])

    def complete(sets):
        require(len(peer_keys) == sets * 3 * len(TRUST))

    with patch.object(q.sites, "check_sites", inventory):
        inputs = q.main(source)
        complete(len(q.NATIVE))
        subprocess.run([sys.executable, "-IB", str(Path(__file__).with_name("response_gate.py"))],
                       check=True, timeout=120)
        expiry.check(heads[-1])
        print("Drills verified ms", elapsed()-start, flush=True)
        trial.check_clocks()
        require(heads == inputs[0] == q.revisions())
        gate = Series(inputs,"trial")
        timing = gate.run()
        complete(len(q.NATIVE) + 2)
        print("Zero credit", json.dumps(timing,sort_keys=True),flush=True)
        require(timing["least_margin_ms"] > 0 and timing["intervals"] == 12 and timing["sets"] == 2)
        result = Series(inputs,"simulation",predecessor=gate).run()
        complete(len(q.NATIVE) + 2 + 12)
        require(q.revisions() == heads and result["candidate"] == timing["candidate"])
    result["distinct_peer_keys"] = len(peer_keys)
    result["job_ms"] = elapsed()-start
    q.check_private(json.dumps(result).encode())
    return result


if __name__ == "__main__":
    try:
        require(len(sys.argv) == 2)
        print("Synthetic simulation only",json.dumps(qualify(Path(sys.argv[1]).absolute()),sort_keys=True))
    except Exception as exc:
        import traceback
        print(type(exc).__name__, [(Path(f.filename).name,f.lineno)
                                   for f in traceback.extract_tb(exc.__traceback__)[-10:]])
        raise SystemExit("Held. Zero credit. Verify cleanup.") from None
