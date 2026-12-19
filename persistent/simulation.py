"""Clock and evidence checks only. Reports cannot authorize an installed run."""
from dataclasses import dataclass

from persistent.endurance import PERIOD, number
from persistent.qualification import require


@dataclass(frozen=True)
class Schedule:
    kind: str

    def __post_init__(self):
        require(type(self.kind) is str and self.kind in ("trial", "simulation"))

    @property
    def count(self):
        return 12 if self.kind == "trial" else 288

    @property
    def window(self):
        return self.count // 3 * PERIOD

    def bounds(self, index):
        require(number(index) and index < self.count)
        return index * PERIOD, (index+1) * PERIOD, index * PERIOD // self.window

    def modeled_seconds(self, real_ms):
        require(number(real_ms) and real_ms <= self.count*PERIOD)
        return real_ms*60//1000 if self.kind == "simulation" else 0


class Origin:
    def __init__(self, raw, utc, gap):
        self.raw, self.utc, self.gap = raw, utc, gap
        self.last = self.wall = 0
        self.failed = False
        self.fault = None

    def reject(self, condition, reason):
        if condition:
            self.fault = reason
            raise ValueError(reason)

    def inspect(self, raw, utc, gap):
        require(not self.failed)
        self.failed = True
        self.reject(not number(raw) or not number(utc) or type(gap) is not int, "invalid-clock")
        offset, wall = raw-self.raw, utc-self.utc
        self.reject(offset < self.last, "monotonic-reversal")
        self.reject(wall < self.wall, "utc-reversal")
        self.reject(abs(offset-wall) > 1000, "utc-drift")
        self.reject(abs(gap-self.gap) > 10, "suspend-gap")
        self.last, self.wall = offset, wall
        self.failed = False
        return offset


@dataclass(frozen=True, repr=False)
class Interval:
    index: int
    sample: int
    start: int
    finish: int
    slot: int
    generation: int
    decisions: int
    fenced: bool
    identities: tuple
    counts: tuple

    def check(self, plan, expected):
        left, right, slot = plan.bounds(expected)
        require(all(number(x) for x in (self.index, self.sample, self.start, self.finish,
                                        self.slot, self.generation, self.decisions)))
        require(self.index == expected and self.slot == slot and type(self.fenced) is bool)
        require(left <= self.sample <= self.start < self.finish < right)
        require(self.counts == (1, 1, 1, 1, 0) and all(number(x) for x in self.counts))
        require(len(self.identities) == len(set(self.identities)) == 7
                and all(type(x) is str and 0 < len(x) <= 128 for x in self.identities))
        require(self.decisions in (6, 7))
        if right % plan.window == 0:
            require(self.fenced)
        return right-self.finish


def summary(plan, rows, elapsed_ms, removed, closed):
    require(type(plan) is Schedule and len(rows) == plan.count and removed is closed is True)
    body = plan.count * PERIOD
    require(number(elapsed_ms) and body <= elapsed_ms < body+PERIOD)
    used, margins = set(), []
    generation = peak = changes = 0
    new = True
    for index, row in enumerate(rows):
        require(type(row) is Interval)
        margins.append(row.check(plan, index))
        require(used.isdisjoint(row.identities))
        used.update(row.identities)
        if new:
            generation += 1
            started, count = index*PERIOD, 0
        count += row.decisions
        require(row.generation == generation and count <= 64 and row.finish-started < 240000)
        peak = max(peak, count)
        new = row.fenced
        if new and (index+1)*PERIOD % plan.window:
            changes += 1
    require(new and changes > 0)
    return {"kind": plan.kind, "measured_ms": elapsed_ms, "modeled_seconds": plan.modeled_seconds(body),
                "intervals": len(rows), "samples": len(rows), "handovers": 2, "successions": changes,
                "decisions": sum(row.decisions for row in rows), "peak_decisions": peak,
                "least_margin_ms": min(margins), "worst_elapsed_ms": PERIOD-min(margins),
                "commits": len(rows), "reads": len(rows), "direct": len(rows), "receipts": len(rows),
                "windows_ms": [0, plan.window, 2*plan.window, body]}
