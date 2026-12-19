"""Zero-credit installed timing gate. No site authority or attended entry point."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import json
from pathlib import Path
import sys
import time
from unittest.mock import patch
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from persistent import qualify as q
from persistent.exchange import now, digest
from persistent.measurement import peak, capacity, live_sites, supervised_io
from persistent.qualification import elapsed, require, suspend_gap, utc_ms, wait_until
from persistent.retention import disposal
from persistent.simulated_roles import Holders
from persistent.simulation import Schedule, Origin, Interval, summary
from persistent.warm import Warm, reserve, rotate_after


def qualify(evidence):
    # No public report or combined rehearsal can start a credited qualification.
    raise ValueError("installed operator drills and exact candidate required")


class Control:
    def __init__(self, stop, actors, candidate, writer):
        self.stop, self.actors, self.candidate, self.writer = stop, actors, candidate, writer
        self.guard = self
        self.plan = Schedule("trial")
        self.offset = 0
        self.size = self.plan.count
        self.installation = None
        self.journal = q.inspect_journal
        self.birth = now()
        self.start = elapsed()
        self.rows, self.times, self.service = [], [], []
        self.failed = self.measuring = self.closed = self.retiring = False
        self.current_stage = "setup"
        self.slot = None
        self.stage_start = self.start
        self.next_beat = 0
        self.fault = None

    def stamp(self):
        return self.origin.inspect(elapsed(), utc_ms(), suspend_gap())

    def cutoff(self):
        return min(self.bound, q.boot_limit(self.actors.origin+self.right))

    def live(self):
        if self.failed:
            return False
        if self.measuring:
            return not self.retiring and self.actors.current(self.slot) and now() < self.cutoff()
        if hasattr(self, "origin") and not self.closed:
            if self.rows and not self.rows[-1].fenced and not self.actors.current(self.slot):
                return False
            if elapsed() >= self.actors.origin+(len(self.rows)+1)*5000:
                return False
        return now()-self.birth < 600000

    def mark(self, stage):
        self.current_stage = stage
        self.stage_start = elapsed()

    def before(self, request):
        op = request.get("operation")
        if op in ("step", "notification", "commit", "read", "begin", "end", "confirm",
                  "finish", "fenced", "compare", "prepare", "done", "closed", "decide",
                  "opened", "accepted", "public", "binding", "started", "final", "committed"):
            self.mark(op)
        if op == "decide":
            label = json.loads(request["payload"])["command"]["op"]
            if label in ("start", "admit", "lease", "read", "vote", "release", "settle", "resume"):
                self.mark(label)
        require(self.live())
        return True

    def after(self, request, result):
        require(self.live())

    def capture(self, peer, writer):
        require(writer == self.writer and len(peer.tasks)+self.offset == len(self.rows)+1)

    def step(self, index, peer, checkpoint):
        index += self.offset
        require(index == len(self.rows) and not self.measuring and self.live())
        left, self.right, self.slot = self.plan.bounds(index)
        if index == 0:
            require(q.revisions() == self.heads)
            self.actors.arm(self.candidate, self.installation or digest([self.writer, peer.bindings]),
                            self.plan.kind)
            self.origin = Origin(self.actors.origin, utc_ms()-(elapsed()-self.actors.origin),
                                 suspend_gap())
        wait_until(self.actors.origin+left)
        self.mark("health")
        require(left <= self.stamp() < self.right)
        require(all(site.poll() is None for site in peer.sites))
        require(peer.ledgers() == peer.before and self.journal(self.writer, checkpoint))
        self.sample = self.stamp()
        new = not peer.running
        generation = len(peer.workers)+int(new)
        if left % self.plan.window == 0:
            self.mark("opening")
            require(new and self.actors.slot == self.slot)
            self.actors.opening(self.slot)
            self.bound = q.boot_limit(self.actors.origin+(self.slot+1)*self.plan.window)
        self.mark("pulse")
        self.actors.pulse(index, self.offset//2+generation)
        self.retiring = False
        self.measuring = True
        require(self.live() and peer.current())
        reserve(0 if new else peer.total, now() if new else self.writer_start, now())
        self.began = self.stamp()
        require(self.began < self.right)
        return {"new": new, "generation": generation, "until": self.bound,
                    "retire": rotate_after(index, self.plan.count//3)}

    def record(self, peer, state):
        require(self.live() and self.stamp() < self.right)
        require(self.journal(self.writer, state["checkpoint"]))
        self.writer_start = state["started"]
        require(now() < state["deadline"] and self.live())
        self.mark("retirement" if state["fenced"] else "completion")
        self.retiring = True
        self.actors.complete(digest([peer.identities, state["checkpoint"]]), state["fenced"])
        end = self.stamp()
        index = len(self.rows)
        row = Interval(index, self.sample, self.began, end, self.slot, self.offset//2+len(peer.workers),
                       peer.meter.decisions+int(peer.plan["new"]), state["fenced"],
                       tuple(digest(x) for x in peer.identities), (1, 1, 1, 1, peer.meter.backlog))
        margin = row.check(self.plan, index)
        self.service.append(peer.meter.service)
        self.rows.append(row)
        self.measuring = False
        self.times.append([self.sample, self.began, end])
        if self.plan.kind == "trial" or (index+1) % 12 == 0:
            q.emit_record(self.plan.kind, "interval", index+1, "margin ms", margin, flush=True)

    def finish(self):
        require(self.actors.slot == 3 and len(self.rows) == self.plan.count)
        wait_until(self.actors.origin+3*self.plan.window)
        self.actual = self.stamp()
        require(self.actual >= 3*self.plan.window and not self.measuring)
        self.mark("terminal")
        self.closed = True
        self.terminal_peak()

    def terminal_peak(self):
        with ThreadPoolExecutor(max_workers=7) as readers:
            self.memory, _ = capacity(readers.map(peak, self.names))

    def supervise(self, pending):
        monitor = Origin(elapsed(), utc_ms(), suspend_gap())
        try:
            while not pending.done():
                monitor.inspect(elapsed(), utc_ms(), suspend_gap())
                permitted = self.live()
                if self.measuring and self.retiring:
                    permitted = not self.failed and now() < self.cutoff()
                if not permitted:
                    if self.measuring and now() >= self.cutoff():
                        self.fault = "interval-expired"
                    elif self.measuring:
                        self.fault = "authority-lost"
                    else:
                        self.fault = "overdue"
                    raise ValueError(self.fault)
                stamp = now()
                if stamp >= self.next_beat:
                    self.stop.beat(stamp+5000)
                    self.next_beat = stamp+1000
                time.sleep(.02)
            monitor.inspect(elapsed(), utc_ms(), suspend_gap())
            return pending.result()
        except BaseException:
            self.failed = True
            self.fault = monitor.fault or self.fault
            raise

    def run(self, heads, packages, payload, label):
        self.heads = heads
        head = heads[-1]
        sites = q.sites
        with q.fixed_uploads(head), ExitStack() as stack, sites.pool() as active, supervised_io(self.live):
            send = sites.launcher.send
            first = True

            def witness(proc, value):
                nonlocal first
                if first:
                    self.stop.observe(True)
                    first = False
                require(self.live())
                return send(proc, value)

            with patch.object(sites.launcher, "send", witness):
                group, bindings = sites.install(active, label, packages, supervise=True)
            self.names = live_sites(active, group)+[self.writer]
            peer = Warm(group, bindings, stack, self)
            peer.names = self.names[:-1]
            self.mark("writer")
            q.exercise(peer.test, payload, head, peer, self, self.writer)
            require(self.closed)
            self.verified = elapsed()
        self.end = elapsed()
        require(disposal(self.names, self.birth, now(), lambda name: not sites.launcher.listed(name)))


def check_clocks():
    """Observe one trial-length span. No workload, grants or trial credit."""
    clock = Origin(elapsed(), utc_ms(), suspend_gap())
    try:
        while clock.last < 60000:
            time.sleep(.1)
            clock.inspect(elapsed(), utc_ms(), suspend_gap())
    except ValueError:
        print("Held before installation", clock.fault, "last good offset ms", clock.last, flush=True)
        raise


def trial(source):
    check_clocks()
    heads, packages, payload, candidate = q.day_inputs(source)
    label = "ohh-015-"+uuid4().hex
    writer = "ohh-015-writer-"+uuid4().hex
    with Holders() as actors, q.Guardian() as stop:
        control = Control(stop, actors, candidate, writer)
        stop.arm(label, writer)
        with ThreadPoolExecutor(max_workers=1) as runner:
            pending = runner.submit(control.run, heads, packages, payload, label)
            try:
                control.supervise(pending)
                stop.confirm()
                require(stop.close())
            except BaseException:
                control.failed = True
                fault = control.origin.fault if hasattr(control, "origin") else None
                print("Held at", control.current_stage, "after", len(control.rows),
                      "complete intervals. Stop category", control.fault or fault or "unclassified", flush=True)
                stop.trip()
                raise
    require(q.revisions() == heads and all(p.poll() == 0 for p in actors.children))
    report = summary(control.plan, control.rows, control.actual, True, control.closed)
    report.update(candidate=candidate, heads=heads, timing_ms=control.times,
                  setup_ms=actors.origin-control.start, peak_bytes=control.memory,
                  terminal_ms=control.verified-actors.origin-control.actual,
                  removal_ms=elapsed()-control.verified, total_ms=elapsed()-control.start,
                  service_ms=control.service, peak_backlog=1, refused=0)
    return report


if __name__ == "__main__":
    try:
        require(len(sys.argv) == 2)
        print(json.dumps(trial(Path(sys.argv[1]).absolute()), sort_keys=True))
    except Exception as exc:
        import traceback
        print(type(exc).__name__, [(Path(f.filename).name, f.lineno)
                                  for f in traceback.extract_tb(exc.__traceback__)[-9:]])
        raise SystemExit("Held. Zero credit. Verify cleanup.") from None
