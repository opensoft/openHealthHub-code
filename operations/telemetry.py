"""Private read-only observations. Only the receiver owns the sampling clock."""
import hmac
import json

from incidents import Incidents

PERIOD = 5000
LIMIT = 2**63-1
FLAGS = ("alive", "authority", "storage")
COUNTERS = ("authorized", "queued", "held", "uncertain", "rejected", "expired")
PUBLIC = (*FLAGS, *COUNTERS, "route", "disposal")
ROUTES = ("idle", "active", "disabled", "paused")
OUTCOMES = ("pending", "failed", "verified")


def require(condition):
    if not condition:
        raise ValueError("observation")


def number(value, maximum=LIMIT):
    require(type(value) is int and 0 <= value <= maximum)
    return value


def validate(sample):
    require(type(sample) is dict and sample.keys() == {*PUBLIC, "progress"})
    for name in FLAGS:
        require(type(sample[name]) is bool)
    if sample["route"] == "unknown":
        require(not sample["alive"] or not sample["storage"])
        require(all(sample[k] is None for k in (*COUNTERS, "progress") if k != "rejected"))
        number(sample["rejected"], 64)
        require(sample["disposal"] in OUTCOMES)
        return sample.copy()
    for name in (*COUNTERS, "progress"):
        number(sample[name], 64)
    require(sample["route"] in ROUTES and sample["disposal"] in OUTCOMES)
    return sample.copy()


def encode(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True, allow_nan=False).encode()


def check_key(key):
    require(type(key) is bytes and len(key) == 32 and any(key))


def sign(key, interval, sample):
    check_key(key)
    body = encode([number(interval), validate(sample)])
    return hmac.digest(key, b"operations/v1\0"+body, "sha256")+body


def authenticate(key, interval, packet):
    if type(packet) is not bytes or not 32 < len(packet) <= 1024:
        return None
    try:
        sequence, sample = json.loads(packet[32:])
        if sequence == interval and hmac.compare_digest(packet, sign(key, interval, sample)):
            return sample
    except (ValueError, TypeError, RecursionError, OverflowError):
        return None
    return None


def pause(route):
    """Direct, role-checked control path. Does not consult any observation."""
    response = route.call("operator", "pause")
    require(response["result"] == "ok" and response["path"] == "paused")


class Receiver:
    def __init__(self, key, start):
        check_key(key)
        self._key = key
        self._start = self._now = self._last = number(start)
        self._slot = -1
        self._sample = None
        self._alerts = Incidents()

    def poll(self, now, packet):
        require(number(now) >= self._now)
        self._now = now
        interval = (now-self._start)//PERIOD
        self._alerts.begin()
        if interval > self._slot:
            sample = authenticate(self._key, interval, packet)
            boundary = self._start+interval*PERIOD
            if interval > self._slot+1:
                self._alerts.gap(boundary-PERIOD-self._last >= PERIOD*2)
            if sample is None:
                self._alerts.gap(boundary-self._last >= PERIOD*2)
            else:
                self._alerts.update(now, sample)
                self._sample = sample
                self._last = boundary
            self._slot = interval
        return self._view() | self._alerts.events()

    def _view(self):
        elapsed = self._now-self._last
        stale = elapsed >= PERIOD*2
        source = None if stale else self._sample
        report = {name: source[name] if source else None for name in PUBLIC}
        ready = all(source[name] for name in FLAGS) if source else None
        return report | {"ready": ready, "age": min(86400, elapsed//1000), "stale": stale}
