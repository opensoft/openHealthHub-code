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
    def __init__(self):
        self.origin = self.last = elapsed()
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
        value = elapsed()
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
