"""PD5 monotonic interval accounting. No route, signing or installation authority.

This reducer consumes verified measurements from a separate supervisor. A unit
fixture or a returned dictionary can never establish attendance or eligibility.
"""
import time

from persistent.custody import token

PERIOD = 5000
SLOT = 300000
WINDOW = 96*SLOT
DAY = 3*WINDOW
METRICS = {"commits", "receipts", "reads", "direct", "backlog", "refused",
           "latency_ms", "peak_bytes"}


def elapsed():
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME)//1_000_000


def number(value):
    return type(value) is int and 0 <= value < 2**63


class Day:
    """One run only. A failure permanently invalidates all elapsed credit."""
    def read_time(self):
        return elapsed()

    def __init__(self):
        self.origin = self.last = self.read_time()
        self.windows = set()
        self.fenced = False
        self.attended = self.intervals = self.pulses = 0
        self.peaks = dict.fromkeys(("latency_ms", "peak_bytes", "backlog"), 0)
        self.refusals = 0

    def check(self, valid):
        if self.fenced or not valid:
            self.fenced = True
            raise ValueError("qualification held")

    def tick(self):
        value = self.read_time()
        self.check(number(value) and self.last <= value)
        age = value-self.origin
        # A measurement cannot substitute for a missing 5-second pulse.
        self.check(age < (self.pulses+1)*PERIOD)
        self.last = value
        return age

    def open(self, window, identity, *, attended):
        age = self.tick()
        self.check(number(window) and window == len(self.windows) == age//WINDOW < 3)
        self.check(self.intervals == window*96 and self.pulses == window*WINDOW//PERIOD)
        self.check(token(identity) and identity not in self.windows and type(attended) is bool)
        self.windows.add(identity)
        self.attended += int(attended)

    def active(self):
        age = self.tick()
        self.check(age < DAY and len(self.windows) == age//WINDOW+1)
        return age

    def pulse(self, present):
        # The caller must attest both current window authority and presence
        # for the designated role holder on every independent receiver tick.
        self.check(present is True and self.active()//PERIOD == self.pulses)
        self.pulses += 1

    def record(self, index, row):
        age = self.active()
        self.check(number(index) and index == self.intervals == age//SLOT)
        self.check(type(row) is dict and row.keys() == METRICS | {"fenced", "removed"})
        self.check(all(number(row[k]) for k in METRICS))
        self.check(row["fenced"] is True and row["removed"] is True)
        self.check(row["commits"] == row["receipts"] == row["reads"] == row["direct"] == 1)
        self.check(0 < row["latency_ms"] < SLOT and row["peak_bytes"] > 0)
        for key in self.peaks:
            self.peaks[key] = max(self.peaks[key], row[key])
        self.refusals += row["refused"]
        self.intervals += 1

    def finish(self):
        self.check(DAY <= self.tick() < DAY+PERIOD)
        self.check(len(self.windows) == 3 and self.pulses == DAY//PERIOD)
        self.check(self.intervals == 288 and self.attended >= 1)
        self.fenced = True
        return dict(intervals=self.intervals, attended=self.attended, refused=self.refusals,
                    **{"max_"+k: v for k, v in self.peaks.items()})

class Watch:
    """Verify separately supplied shift grants, presence and interval attestations.

    The trusted caller must provision each holder independently. The observer
    verifies human presence out of band before countersigning the attended
    shift. Cryptographic possession alone cannot prove human attendance.
    """
    authorities = ("source", "destination", "approver", "observer")
    roster = {*authorities, "operator0", "operator1", "operator2"}

    def __init__(self, scope, keys, attended, fence):
        from persistent.custody import valid_key
        if not (token(scope) and number(attended) and attended < 3 and callable(fence)
                and type(keys) is dict and keys.keys() == self.roster
                and all(valid_key(k) for k in keys.values())
                and len(set(keys.values())) == len(self.roster)):
            raise ValueError("qualification held")
        self.day = Day()
        self.keys = keys.copy()
        self.attended = attended
        self.scope = scope
        self.fence = fence
        self.current = -1
        self.closed = False

    def halt(self):
        self.day.fenced = True
        if not self.closed:
            self.closed = True
            try:
                self.fence(self.current)
            except Exception:
                raise ValueError("qualification held") from None

    def verify(self, operation, provers, row=None):
        from hashlib import sha256
        import secrets
        from distribution import seal
        from persistent.custody import signed
        try:
            self.day.check(not self.closed)
            start = self.day.tick()
            slot = start//WINDOW
            operator = f"operator{slot}"
            self.day.check(slot < 3 and slot == self.current + int(operation == "open"))
            if operation == "open" and self.current >= 0:
                self.day.check(self.fence(self.current) is True)
            if row is not None:
                self.day.check(type(row) is dict and row.keys() == METRICS | {"fenced", "removed"})
                self.day.check(all(number(row[key]) for key in METRICS))
                self.day.check(row["removed"] is row["fenced"] is True)
            body = seal.encode({"scope": self.scope, "start": self.day.origin, "role": operator,
                                    "operation": operation, "window": slot, "attended": slot == self.attended,
                                    "sample": self.day.pulses, "interval": self.day.intervals,
                                    "deadline": self.day.origin+(slot+1)*WINDOW, "row": row,
                                    "challenge": secrets.token_hex(32)})
            for role in (*self.authorities, operator):
                message = b"openHealthHub/persistent/window/v1\0" + role.encode() + b"\0" + body
                signed(self.keys[role], provers[role](message), message)
            self.day.check(self.day.tick()//PERIOD == start//PERIOD)
            if operation == "open":
                self.day.open(slot, sha256(self.keys[operator]).hexdigest(),
                              attended=slot == self.attended)
                self.current = slot
            elif operation == "pulse":
                self.day.pulse(True)
            elif operation == "measure":
                self.day.check(self.day.pulses > start//PERIOD)
                self.day.record(self.day.intervals, row)
            else:
                self.day.check(False)
        except Exception:
            self.halt()
            raise ValueError("qualification held") from None

    def begin(self, provers):
        self.verify("open", provers)

    def pulse(self, provers):
        self.verify("pulse", provers)

    def measure(self, row, provers):
        self.verify("measure", provers, row)

    def finish(self):
        try:
            result = self.day.finish()
            self.closed = True
            if self.fence(self.current) is not True:
                raise ValueError("qualification held")
            return result
        except Exception:
            self.halt()
            raise ValueError("qualification held") from None


class PulseTrain:
    """One observer cadence. An absent or late sample cannot authorize an RPC."""
    def __init__(self, origin):
        self.origin = self.last = origin
        self.samples = 0
        self.closed = False

    def sample(self, current):
        if (self.closed or not number(current) or current < self.last
                or (current-self.origin)//PERIOD != self.samples):
            self.stop()
            raise ValueError("invalid sample")
        self.last = current
        self.samples += 1

    def permits(self, current):
        return (not self.closed and number(current) and self.samples > 0
                and self.last <= current < self.origin+self.samples*PERIOD)

    def stop(self):
        self.closed = True


def interval_row(counts, duration, peak, fenced, removed):
    if (type(counts) is not dict or counts.keys() != METRICS - {"latency_ms", "peak_bytes"}
            or not all(number(n) for n in counts.values())
            or any(counts[name] != 1 for name in ("commits", "receipts", "reads", "direct"))
            or not number(duration) or not 0 < duration < SLOT or not number(peak) or peak < 1
            or fenced is not True or removed is not True):
        raise ValueError("incomplete measurement")
    return dict(counts, latency_ms=duration, peak_bytes=peak, fenced=fenced, removed=removed)
