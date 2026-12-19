"""Fixed-length synthetic day with externally supplied, per-window decision channels."""
from dataclasses import dataclass
from hashlib import sha256
import re
import secrets
import select
import socket
import time

from persistent.custody import signed, token, valid_key
from persistent.endurance import DAY, SLOT, WINDOW, PERIOD, Day, elapsed as boot, number
from persistent.exchange import canonical


def require(ok):
    if not ok:
        raise ValueError("day held")


def elapsed():
    """Independent observation. Adjusted guest time must not accelerate the day."""
    return time.clock_gettime_ns(time.CLOCK_MONOTONIC_RAW)//1_000_000


def suspend_gap():
    # Reading both clocks together separates missed suspend time from clock discipline.
    return boot()-time.monotonic_ns()//1_000_000


def boot_limit(observation_end):
    """Map a remaining duration once. No absolute epoch crosses clock domains."""
    stamp = boot()
    remaining = observation_end-elapsed()
    return stamp+remaining if remaining > 0 else 0


def wait_until(deadline):
    previous = elapsed()
    while previous < deadline:
        time.sleep((deadline-previous)/1000)
        stamp = elapsed()
        require(stamp >= previous)
        previous = stamp


class ObservedDay(Day):
    def read_time(self):
        return elapsed()


def utc_ms():
    return time.time_ns() // 1_000_000


def roles(attended):
    common = {"source", "destination", "approver", "observer", "operator", "stop", "backup"}
    return common | {"presence"} if attended else common


@dataclass(frozen=True)
class Plan:
    scope: str
    start: int
    attended: int
    keys: tuple

    def end(self, slot):
        require(number(slot) and slot < 3)
        return self.start + (slot+1)*WINDOW


def plan(scope, start, attended, windows):
    """Only public keys. Enrol independently controlled holders before arming."""
    from types import MappingProxyType
    require(token(scope) and number(start) and number(start+DAY) and number(attended)
            and attended < 3 and len(windows) == 3)
    seen = set()
    roster = []
    for i, keys in enumerate(windows):
        require(keys.keys() == roles(i == attended))
        for key in keys.values():
            require(valid_key(key) and key not in seen)
            seen.add(key)
        roster.append(MappingProxyType(dict(keys)))
    return Plan(scope, start, attended, tuple(roster))


def roster_hash(schedule):
    keys = [{role: key.hex() for role, key in window.items()} for window in schedule.keys]
    return sha256(canonical([schedule.attended, keys])).hexdigest()


class Challenge:
    """A fresh, scoped decision over the complete request, never a bearer grant."""
    def __init__(self, schedule, packet):
        slot = packet["slot"]
        require(number(slot) and slot < 3)
        self.keys = schedule.keys[slot]
        self.body = canonical({"roster": roster_hash(schedule), "scope": schedule.scope, "start": schedule.start,
                                   "end": schedule.end(slot), "attended": slot == schedule.attended,
                                   "request": packet, "nonce": secrets.token_hex(32)})
        self.used = False

    def message(self, role):
        require(role in self.keys)
        return b"openHealthHub/persistent/day/v1\0"+role.encode()+b"\0"+self.body

    def verify(self, proofs):
        require(not self.used and type(proofs) is dict and proofs.keys() == self.keys.keys())
        for role, key in self.keys.items():
            signed(key, proofs[role], self.message(role))
        self.used = True
        return True


class Channels:
    """Connected local private sockets only. No listener, address or signing material."""
    def __init__(self, keys, pipes):
        require(type(pipes) is dict and keys.keys() == pipes.keys())
        self.pipes = {}
        for role, stream in pipes.items():
            require(isinstance(stream, socket.socket) and stream.family == socket.AF_UNIX
                    and stream.type == socket.SOCK_SEQPACKET and not stream.get_inheritable()
                    and not stream.getsockname() and not stream.getpeername())
            require(stream not in self.pipes)
            self.pipes[stream] = role

    def exchange(self, challenge, deadline):
        pending = self.pipes.copy()
        for stream in pending:
            stream.setblocking(False)
        for stream, role in pending.items():
            message = challenge.message(role)
            require(elapsed() < deadline and stream.send(message) == len(message))
        proofs = {}
        while pending:
            remaining = deadline-elapsed()
            require(remaining > 0)
            ready, _, _ = select.select(list(pending), [], [], remaining/1000)
            require(ready)
            for stream in ready:
                data = stream.recv(65)
                require(len(data) == 64)
                proofs[pending.pop(stream)] = data
        require(elapsed() < deadline)
        return proofs

    def notify(self, role, message, deadline):
        stream, = (s for s, label in self.pipes.items() if label == role)
        stream.setblocking(False)
        require(elapsed() < deadline and stream.send(message) == len(message))
        ready, _, _ = select.select([stream], [], [], max(0, deadline-elapsed())/1000)
        require(ready and elapsed() < deadline)
        return stream.recv(65)

    def close(self):
        for stream in self.pipes:
            stream.close()


class Cadence:
    def __init__(self, start, origin):
        self.start, self.origin = start, origin
        self.suspension = suspend_gap()
        self.index = 0
        self.failed = False

    def check(self, tick, wall, boot):
        if (self.failed or tick != self.index or not number(wall) or not number(boot)
                or abs(suspend_gap()-self.suspension) > 10
                or (boot-self.origin)//PERIOD != tick
                or abs((wall-self.start)-(boot-self.origin)) > 1000):
            self.failed = True
            raise ValueError("clock discontinuity")
        self.index += 1


class Lease:
    """A missing, expired or revoked observation cannot authorize a peer action."""
    def __init__(self):
        self.bounds = (0, 0)
        self.until = 0
        self.closed = False
        self.window = None
        self.worker_end = 0

    def bound(self, start, end):
        wall = utc_ms()
        require(not self.closed and self.window is None and start <= wall < end)
        self.window = start, end
        self.until = elapsed()+end-wall

    def cutoff(self):
        if self.closed:
            return 0
        if self.window is None:
            return self.bounds[1]
        boot, wall = elapsed(), utc_ms()
        if not self.window[0] <= wall < self.window[1]:
            self.close()
            return 0
        return min(self.bounds[1], self.until, boot+self.window[1]-wall)

    def renew(self, start, end, until):
        require(not self.closed and start >= self.bounds[1] and start < end <= start+PERIOD
                and start < until)
        self.until = min(until, self.until) if self.window else until
        require(start < self.until)
        self.worker_end = boot_limit(min(end, self.until))
        self.bounds = start, min(end, self.until)

    def writer_cutoff(self):
        deadline = min(self.worker_end, boot_limit(self.cutoff()))
        return deadline if boot() < deadline else 0

    def live(self):
        return (not self.closed and self.bounds[0] <= elapsed() < self.cutoff()
                and self.writer_cutoff() != 0)

    def before_request(self):
        # Wait before taking a new job or read. Never wait here with a transaction open.
        limit = elapsed()+PERIOD
        while not self.closed and elapsed() < min(limit, self.until):
            if self.live() and self.cutoff()-elapsed() >= 3800:
                return
            time.sleep(.01)
        raise ValueError("no complete observation available")

    def close(self):
        self.closed = True


def turnover(index, intervals, samples, removed, closed):
    require(number(index) and 1 <= index <= 3 and intervals == index*WINDOW//SLOT
            and samples == index*WINDOW//PERIOD and removed is closed is True)
    return True


class Progress:
    """Watch admitted work independently of the signing loop and installation time."""
    def __init__(self):
        self.since = None
        self.failed = False

    def change(self, at, eligible):
        self.since = at if eligible else None

    def check(self, at):
        queued = self.since
        if self.failed or (queued is not None and at-queued >= 30_000):
            self.failed = True
            raise ValueError("stalled work")
        return True


class Load:
    """Count signed writer outcomes on the one-job path and time the native effect."""
    sequence = ("admit", "lease", "vote", "settle", "read", "release")

    def __init__(self):
        self.start = self.service = self.peak = None
        self.refused = self.decisions = self.backlog = self.high = 0
        self.commits = {}

    def reserve(self, at):
        require(number(at))
        if self.start is not None:
            self.refused += 1
            return False
        self.start = at
        return True

    def admit(self, at):
        require(self.reserve(at))

    def accepted(self, op, at):
        require(number(at) and self.start is not None and at >= self.start)
        require(self.decisions < len(self.sequence) and self.sequence[self.decisions] == op)
        self.decisions += 1
        if op == "admit":
            self.backlog += 1
            self.high = max(self.high, self.backlog)

    def commit(self, at):
        require(number(at) and self.start is not None and self.start < at < self.start+SLOT
                and self.service is None)
        self.service = at-self.start
        second = at//1000
        self.commits[second] = self.commits.get(second, 0)+1
        self.backlog -= 1

    def fenced(self, count, previous):
        require(self.peak is None and previous == [] and number(count))
        require(count == self.decisions == len(self.sequence) and self.backlog == 0)
        self.peak = count

    def report(self):
        require(self.service and self.peak and self.commits)
        return {"commits": sum(self.commits.values()), "service_ms": self.service, "peak_backlog": self.high,
                    "peak_decisions": self.peak, "decision_limit": 64,
                    "peak_commits_per_second": max(self.commits.values()), "refused": self.refused}


class Inventory:
    def start(self, group, writer, birth):
        require(re.fullmatch("ohh-015-[a-f0-9]{32}", group) and number(birth)
                and re.fullmatch("ohh-015-writer-[a-f0-9]{32}", writer))
        self.birth = birth
        self.names = {group+"-approval", writer}
        self.names.update(f"{group}-{i}-{role}" for i in range(3) for role in ("chart", "practice"))

    def check(self, removed, end, settled, fenced):
        require(len(removed) == 8 and set(removed) == self.names
                and number(end) and self.birth <= end <= self.birth+DAY
                and settled is fenced is True)
        return True


class Watchdog:
    def __init__(self, origin, stop):
        self.last = origin
        self.deadline = origin+PERIOD
        self.stop = stop
        self.closed = False

    def poll(self, value):
        require(not self.closed)
        if not number(value) or not self.last <= value < self.deadline:
            self.closed = True
            self.stop()
            raise ValueError("watchdog")
        self.last = value

    def beat(self, value, deadline):
        self.poll(value)
        require(number(deadline) and value < deadline <= value+2*PERIOD)
        self.deadline = deadline


def status(slot, backlog, measuring):
    require(number(slot) and slot < 3 and number(backlog) and backlog <= 1
            and type(measuring) is bool)
    return {"readiness": "measuring" if measuring else "paused", "backlog": backlog, "window": slot}


class Controller:
    request = Challenge

    def __init__(self, schedule, link, stop):
        self.plan, self.link, self.stop = schedule, link, stop
        self.day = ObservedDay()
        self.cadence = Cadence(schedule.start, self.day.origin)
        self.lease = Lease()
        self.failed = self.finished = False
        self.measuring = False
        self.backlog = 0
        self.opened = 0
        self.closed = []
        self.observed = []
        self.progress = Progress()
        self.peak = {}

    def halt(self):
        self.lease.close()
        if not self.failed and not self.finished:
            self.failed = self.day.fenced = True
            self.stop.trip()

    def authorize(self, slot, operation, deadline, row=None):
        require(not self.failed and not self.finished)
        packet = {"operation": operation, "slot": slot, "tick": self.day.pulses,
                      "interval": self.day.intervals, "row": row}
        challenge = self.request(self.plan, packet)
        proofs = self.link.exchange(challenge, deadline)
        require(challenge.verify(proofs) and elapsed() < deadline)
        return True

    def close_shift(self, slot, deadline):
        self.lease.close()
        removed = self.stop.quiet()
        require(removed is True)
        receipt = self.authorize(slot, "close", deadline)
        turnover(slot+1, self.day.intervals, self.day.pulses, removed, receipt)
        self.link.retire(slot)
        self.closed.append(self.plan.end(slot))
        self.observed.append(utc_ms())

    def pulse(self):
        try:
            require(not self.failed and not self.finished)
            tick = self.day.pulses
            self.cadence.check(tick, utc_ms(), elapsed())
            slot = tick*PERIOD//WINDOW
            require(slot < 3)
            due = self.day.origin + tick*PERIOD
            deadline = due + PERIOD
            if tick % (WINDOW//PERIOD) == 0:
                if slot:
                    self.close_shift(slot-1, deadline)
                    self.lease = Lease()
                self.lease.bound(self.plan.start+slot*WINDOW, self.plan.end(slot))
                self.authorize(slot, "open", deadline)
                self.day.open(slot, sha256(self.plan.keys[slot]["operator"]).hexdigest(),
                              attended=slot == self.plan.attended)
                self.opened += 1
            try:
                self.progress.check(elapsed())
            except ValueError:
                try:
                    self.halt()
                finally:
                    self.link.incident(slot, "stall")
                raise
            self.authorize(slot, "pulse", deadline, status(slot, self.backlog, self.measuring))
            self.day.pulse(True)
            self.stop.beat(boot_limit(deadline+PERIOD))
            self.lease.renew(due, deadline, self.day.origin+(slot+1)*WINDOW)
        except Exception:
            self.halt()
            raise ValueError("missing window authority") from None

    def measure(self, report):
        try:
            row, load = report
            require(self.lease.live() and row["backlog"] == 0 and row["refused"] == load["refused"])
            require(load.keys() == {"service_ms", "peak_backlog", "peak_decisions", "decision_limit",
                                    "commits", "refused", "peak_commits_per_second"})
            require(all(number(v) for v in load.values()) and load["commits"] == 1
                    and load["peak_commits_per_second"] == 1 and load["peak_backlog"] == 1
                    and 0 < load["peak_decisions"] <= load["decision_limit"] == 64
                    and 0 < load["service_ms"] <= row["latency_ms"])
            self.stop.confirm()
            require(self.lease.live())
            # Validate the closed row before any external communication.
            self.day.record(self.day.intervals, row)
            self.authorize(self.opened-1, "measure", self.lease.cutoff(),
                           {"outcome": row, "capacity": load})
            for k in ("peak_backlog", "peak_decisions", "service_ms", "peak_commits_per_second"):
                self.peak[k] = max(load[k], self.peak.get(k, 0))
        except Exception:
            self.halt()
            raise ValueError("measurement held") from None

    def finish(self):
        try:
            require(not self.failed and self.opened == 3 and len(self.closed) == 2)
            self.cadence.check(DAY//PERIOD, utc_ms(), elapsed())
            self.close_shift(2, self.day.origin+DAY+PERIOD)
            totals = self.day.finish()
            require(self.stop.close() is True)
            self.finished = True
            return {"totals": totals, "samples": self.day.pulses, "peaks": self.peak,
                        "boundaries": [self.plan.start, *self.closed], "seconds": DAY//1000,
                        "observed_closures": self.observed}
        except Exception:
            self.halt()
            raise ValueError("day incomplete") from None


def record_due(guard, deadline, report):
    # Let the next sample renew authority when signatures would race this pulse.
    # Never defer beyond the originating five-minute interval.
    if deadline-elapsed() < 900:
        require(deadline < guard.day.origin+(guard.day.intervals+1)*SLOT)
        return False
    record_before(guard, deadline, report)
    return True


def observed_result(pending, deadline):
    from persistent.measurement import collect
    return collect(pending, deadline, clock=elapsed)


def observe(task, guard, ticks):
    from persistent.measurement import run_tasks
    with run_tasks(guard) as workers:
        pending = None
        for tick in range(ticks):
            due = guard.day.origin + tick*PERIOD
            wait_until(due)
            next_cohort = tick % (SLOT//PERIOD) == 0
            if next_cohort:
                require(pending is None and guard.day.intervals == tick*PERIOD//SLOT)
            guard.pulse()
            if next_cohort:
                guard.measuring = True
                pending = workers.submit(task, guard)
            if pending is not None:
                report = observed_result(pending, due+PERIOD)
                if report is not None and record_due(guard, due+PERIOD, report):
                    pending = None
                    guard.measuring = False
        require(pending is None)
        wait_until(guard.day.origin+ticks*PERIOD)
        return guard.finish()


def full_day(task, schedule, control):
    """No clock, duration, resume point or replacement record can be supplied."""
    require(type(schedule) is Plan and callable(task) and control is not None)
    return observe(task, Controller(schedule, control.link, control.stop), DAY//PERIOD)


class Roster:
    """Each pre-enrolled holder has an independent pipe, retired at shift closure."""
    def __init__(self, schedule, streams):
        import os
        require(len(streams) == 3)
        self.schedule = schedule
        seen = set()
        self.channels = []
        for keys, pipes in zip(schedule.keys, streams, strict=True):
            channel = Channels(keys, pipes)
            for endpoint in channel.pipes:
                inode = os.fstat(endpoint.fileno()).st_ino
                require(inode not in seen)
                seen.add(inode)
            self.channels.append(channel)
        self.slot = 0

    def incident(self, slot, cause):
        require(slot == self.slot < 3 and cause == "stall")
        for role in ("operator", "backup"):
            decision = Challenge(self.schedule, {"operation": "incident", "slot": slot,
                                                       "cause": cause, "recipient": role})
            message = decision.message(role)
            deadline = elapsed()+PERIOD
            try:
                receipt = self.channels[slot].notify(role, message, deadline)
                signed(decision.keys[role], receipt, message)
                require(elapsed() < deadline)
                return role
            except (OSError, ValueError):
                continue
        raise ValueError("unacknowledged incident")

    def ready(self):
        # Reachability only. No future authorization or human attendance inferred.
        require(self.slot == 0 and utc_ms() < self.schedule.start)
        for slot, channel in enumerate(self.channels):
            packet = {"operation": "readiness", "slot": slot, "tick": 0, "interval": 0, "row": None}
            challenge = Challenge(self.schedule, packet)
            deadline = elapsed()+PERIOD
            require(challenge.verify(channel.exchange(challenge, deadline)) and elapsed() < deadline)
        require(utc_ms() < self.schedule.start)
        return True

    def exchange(self, challenge, deadline):
        require(self.slot < 3 and challenge.keys is self.schedule.keys[self.slot])
        return self.channels[self.slot].exchange(challenge, deadline)

    def retire(self, slot):
        require(self.slot == slot < 3)
        self.channels[slot].close()
        self.slot += 1

    def close(self):
        for item in self.channels:
            item.close()


class Transition:
    """Verify that the per-set decision signer cannot act after teardown."""
    holder = None

    def observe(self, holder):
        require(self.holder is None and holder is not None and not holder.key.closed)
        challenge = secrets.token_bytes(32)
        signed(holder.public, holder.sign(challenge), challenge)
        self.holder = holder

    def finish(self):
        require(self.holder is not None and self.holder.key.closed)
        try:
            self.holder.sign(b"retired")
        except (OSError, ValueError, RuntimeError):
            self.holder = None
            return True
        raise ValueError("old signer remains usable")


def record_before(guard, deadline, report):
    require(elapsed() < deadline)
    guard.measure(report)
    require(elapsed() < deadline)
