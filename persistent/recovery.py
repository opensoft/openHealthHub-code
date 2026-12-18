"""PD6/PD7. Observe from outside the sender. Resume requires separate authority."""
from pathlib import Path
import sys

from persistent.custody import token
from persistent.endurance import elapsed, number

# The 014 receiver uses its sibling incidents module. Load only the two
# committed modules in the pinned, isolated target.
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "operations"))
try:
    from operations import telemetry
finally:
    sys.path.pop(0)

HISTORIES = ("source", "practice", "receipts", "spent", "revocations",
             "checkpoint", "witness", "ledger")
CHECKS = {"verified", "authority", "readable", "paused", "prior_fenced", "exclusive"}


def require(value):
    if not value:
        raise ValueError("recovery held")


class Monitor:
    """One primary notice per incident. Escalate on the next unacknowledged tick."""
    def __init__(self, key, alert):
        self.start = elapsed()
        self.receiver = telemetry.Receiver(key, self.start)
        self.emit = alert
        self.last = -1
        self.notices = {}
        self.acked = set()

    def acknowledge(self, notice, actor):
        if type(notice) is not dict or actor not in ("primary", "backup"):
            return False
        notice_id = notice.get("id")
        if (not number(notice_id) or notice_id in self.acked or notice.get("to") != actor
                or notice != self.notices.get(notice.get("cause"))):
            return False
        self.acked.add(notice_id)
        return True

    def sample(self, packet):
        now = elapsed()
        slot = (now-self.start)//telemetry.PERIOD
        require(slot > self.last)
        self.last = slot
        view = self.receiver.poll(now, packet)
        for cause in view["cleared"]:
            item = self.notices.pop(cause)
            self.acked.discard(item["id"])
        for cause, item in list(self.notices.items()):
            if item["to"] == "primary" and item["id"] not in self.acked:
                self.notices[cause] = item | {"to": "backup"}
                self.emit(self.notices[cause].copy())
        for i, cause in enumerate(view["opened"]):
            item = dict(id=slot*16+i, cause=cause, to="primary")
            self.notices[cause] = item
            self.emit(item.copy())
        return view


def stop(pause, fence, observe):
    """Operator action through independent channels. Never called by Monitor."""
    try:
        if pause() is True and observe() is True:
            return "paused"
    except Exception:
        pass
    fence()
    require(observe() is True)
    return "fenced"


def emergency(session, prove):
    """Invoke only the independently provisioned stop capability."""
    session.external_stop.fence(prove)
    require(session.process is None and (session.folder / "external-stop").is_file())
    return "fenced"


class Drill:
    """Start at the first independent fault observation, before recovery work."""
    resumed = False

    def __init__(self, witness):
        self.start = elapsed()
        require(type(witness) is dict and witness.keys() == {*HISTORIES, "generation", "pending"})
        require(all(token(witness[k]) for k in HISTORIES))
        require(number(witness["generation"]) and witness["generation"] > 0
                and number(witness["pending"]))
        self.expected = witness.copy()
        self.started_check = self.confirmed = False

    def verify(self, restored, safety):
        require(not self.started_check)
        self.started_check = True
        require(type(restored) is dict and restored == self.expected)
        require(number(restored["generation"]) and number(restored["pending"]))
        require(type(safety) is dict and safety.keys() == CHECKS)
        require(all(flag is True for flag in safety.values()))
        duration = elapsed()-self.start
        require(number(duration) and duration <= 3_600_000)
        self.confirmed = True
        return duration

    def handback(self, *, approved, exclusive, compatible, checkpoint, pending, path):
        require(self.confirmed and approved is exclusive is compatible is True)
        require(path in ("direct", "persistent") and checkpoint == self.expected["checkpoint"])
        require(number(pending) and pending == self.expected["pending"] == 0)
        self.confirmed = False
        return "eligible for separate resume review"
