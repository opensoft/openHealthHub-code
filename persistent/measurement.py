"""Installed workload observation. Each measurement spans setup through disposal."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from hashlib import sha256
import selectors
import json
from persistent.qualification import Load, Transition
from unittest.mock import patch
import subprocess
import time

from installed import run as sites
from persistent.endurance import PERIOD, SLOT, PulseTrain, Watch, elapsed, interval_row
from persistent.retention import disposal
from persistent.synthetic import Signer


def peak(name):
    # A cgroup peak is a high-water mark, not a simultaneous RSS snapshot.
    script = ('from pathlib import Path; root=Path("/sys/fs/cgroup"); '
              'events=dict(row.split() for row in (root/"memory.events").read_text().splitlines()); '
              'print(int((root/"memory.peak").read_text()),int(events["max"]),int(events["oom"]))')
    program = "python3" if name.startswith("ohh-015-writer-") else "env/bin/python"
    result = subprocess.run(["docker", "exec", name, program, "-IB", "-c", script],
                            timeout=8, capture_output=True, check=True)
    size, maximum, oom = map(int, result.stdout.split())
    sites.require(not result.stderr)
    return size, maximum, oom


def capacity(samples):
    values = list(samples)
    sites.require(len(values) == 7)
    sites.require(all(size > 0 and maximum == oom == 0 for size, maximum, oom in values))
    return sum(row[0] for row in values), sum(row[1] for row in values)


class Measurement:
    def __init__(self, sites_by_name, birth, live, guard=None, observed_birth=None):
        self.observed_birth = observed_birth if guard else birth
        self.guard = guard
        self.names = list(sites_by_name)
        self.birth = birth
        self.live = live
        self.counts = self.peak = self.fenced = None
        self.load = Load()
        self.transition = Transition()

    def observed(self):
        from persistent import qualification
        return qualification.elapsed() if self.guard else elapsed()

    def before(self, request):
        check_live(self.live)
        if self.guard and request["operation"] in ("notification", "begin"):
            self.guard.lease.before_request()
            check_live(self.live)
        if request["operation"] == "decide":
            if json.loads(request["payload"])["command"]["op"] == "admit":
                return self.load.reserve(self.observed())
        return True

    def accepted(self, op):
        stamp = self.observed()
        self.load.accepted(op, stamp)
        if self.guard:
            self.guard.backlog = self.load.backlog
            self.guard.progress.change(stamp, self.load.backlog > 0)

    def after(self, request, result):
        op = request["operation"]
        if op == "finish" and result is True:
            self.load.commit(self.observed())
            if self.guard:
                self.guard.backlog = self.load.backlog
                self.guard.progress.change(self.observed(), False)
        if op == "fenced" and result is True:
            budget = request["budget"]
            sites.require(budget.keys() == {"count", "prior_counts"})
            self.load.fenced(budget["count"], budget["prior_counts"])

    def capture(self, peer, writer):
        sites.require(self.counts is None and self.live())
        self.names.append(writer)
        sites.require(len(set(self.names)) == 7)
        self.fenced = peer.fence_generation == len(peer.workers) == 1
        self.counts = peer.counts
        with ThreadPoolExecutor(max_workers=7) as readers:
            self.peak, _ = capacity(readers.map(peak, self.names))
        application = self.load.report()
        sites.require(self.counts["commits"] == application["commits"])
        self.counts = dict(self.counts, refused=application["refused"])
        sites.require(self.live())

    def close(self):
        sites.require(self.live() and self.counts is not None and self.counts["backlog"] == 0)
        sites.require(self.transition.finish())
        removed = {name: not sites.launcher.listed(name) for name in self.names}
        end = elapsed()
        closed = disposal(self.names, self.birth, end, removed.get)
        return interval_row(self.counts, self.observed()-self.observed_birth, self.peak, self.fenced, closed)


class Rehearsal:
    """Isolated synthetic key exercise. No attended shift, run resumption or admission."""
    def __init__(self, stack, scope):
        holders = {k: Signer(stack) for k in Watch.roster}
        self.provers = {k: key.sign for k, key in holders.items()}
        self.watch = Watch(sha256(scope).hexdigest(), {k: v.public for k, v in holders.items()},
                           attended=2, fence=lambda _: self.stop())
        self.stopped = False
        self.watch.begin(self.provers)

    def stop(self):
        self.stopped = True
        return True

    def pulse(self):
        self.watch.pulse(self.provers)

    def measure(self, row):
        self.watch.measure(row, self.provers)

    def halt(self):
        self.watch.halt()


def live_sites(active, group):
    sites.require(len(group) == len(set(group)) == 6 and len(active) == 7)
    names = []
    for name, process in active.items():
        if process in group:
            sites.require(process.poll() is None)
            names.append(name)
        else:
            sites.require(name.endswith("-approval") and process.poll() == 0)
    sites.require(len(names) == 6)
    return names


def check_live(live):
    sites.require(live() is True)


@contextmanager
def supervised_io(live):
    if live is None:
        yield
        return

    def wait(stream, event, deadline):
        with selectors.DefaultSelector() as selector:
            selector.register(stream, event)
            while True:
                check_live(live)
                left = deadline-time.monotonic()
                sites.require(left > 0)
                if selector.select(min(.25, left)):
                    check_live(live)
                    return

    with patch.object(sites.launcher, "wait", wait):
        yield


@contextmanager
def run_tasks(guard):
    with ThreadPoolExecutor(max_workers=1) as workers:
        try:
            yield workers
        finally:
            guard.halt()


def collect(pending, due, *, clock=None):
    clock = clock or elapsed
    try:
        row = pending.result(timeout=max(0, due-clock())/1000)
    except TimeoutError:
        if not pending.done():
            return None
        row = pending.result()
    sites.require(clock() < due)
    return row


def rehearse(task, guard):
    """Require two new cohorts, each within a real five-minute period, and no time credit."""
    with run_tasks(guard) as workers:
        guard.pulse()
        origin = guard.watch.day.origin
        clock = PulseTrain(origin)
        clock.sample(elapsed())

        def live():
            # A peer can arrive while the next authorization is being checked.
            # Never act during that gap. A lost pulse still invalidates the run.
            start = elapsed()
            while not clock.closed and elapsed()-start < 500:
                if clock.permits(elapsed()):
                    return True
                time.sleep(.01)
            return False

        rows = []
        pending = None
        try:
            for tick in range(2*SLOT//PERIOD):
                due = origin+tick*PERIOD
                if tick:
                    time.sleep(max(0, (due-elapsed())/1000))
                    guard.pulse()
                    clock.sample(elapsed())
                if tick % (SLOT//PERIOD) == 0:
                    sites.require(len(rows) == tick*PERIOD//SLOT)
                    pending = workers.submit(task, live)
                if pending is not None:
                    row = collect(pending, due+PERIOD)
                    if row is not None:
                        guard.measure(row)
                        rows.append(row)
                        pending = None
            sites.require(len(rows) == 2)
            time.sleep(max(0, (origin+2*SLOT-elapsed())/1000))
            duration = elapsed()-origin
            sites.require(2*SLOT <= duration < 2*SLOT+PERIOD)
            return {"duration_ms": duration, "samples": clock.samples, "cohorts": rows,
                        "qualification_seconds": 0}
        finally:
            clock.stop()
