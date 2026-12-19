"""Model disposable copy lifetimes and separately supplied site policy coverage."""
from persistent.endurance import DAY, number

CLASSES = {"facts": "transient", "references": "ledger", "receipts": "ledger",
           "history": "peer", "audit": "redacted", "trust": "vault",
           "recovery": "sealed", "exports": "redacted"}
KEYS = {"purpose", "owner", "clock", "storage", "policy", "version", "deletion",
        "verification", "exception", "scope", "expires"}


def synthetic_policies():
    return {name: {"purpose": "qualification", "owner": "synthetic-custodian",
                       "clock": "first creation", "storage": store, "policy": "disposable-"+name,
                       "version": "1", "deletion": "remove all copies", "verification": "external receipt",
                       "exception": "none", "scope": "synthetic", "expires": DAY}
            for name, store in CLASSES.items()}


def gaps(policies, now, *, synthetic=False):
    missing = []
    for key, storage in CLASSES.items():
        row = policies.get(key) if type(policies) is dict else None
        if (type(row) is not dict or row.keys() != KEYS or not number(now)
                or not number(row["expires"]) or row["expires"] <= now
                or row["storage"] != storage
                or any(type(row[k]) is not str or not row[k].strip()
                       for k in KEYS - {"expires"})
                or row["scope"] != ("synthetic" if synthetic is True else "site")
                or (not synthetic and (row["purpose"] == "qualification"
                                       or row["policy"].startswith("disposable-")))):
            missing.append(key)
    return missing


class Copies:
    """Track absolute destruction deadlines. A failure never releases pending work."""
    def __init__(self):
        self.limits = {}
        self.last = 0
        self.failed = self.closed = False

    def require(self, test):
        if self.failed or self.closed or not test:
            self.failed = True
            raise ValueError("retention held")

    def advance(self, now):
        self.require(number(now) and self.last <= now)
        self.last = now

    def create(self, name, now):
        self.advance(now)
        self.require(type(name) is str and name and name not in self.limits)
        self.limits[name] = now+(30*DAY if name == "export" else DAY)

    def deadline(self, name):
        self.require(name in self.limits)
        return self.limits[name]

    def copy(self, source, name, now):
        parent = self.deadline(source)
        self.require(number(now) and now < parent)
        self.create(name, now)
        self.limits[name] = min(parent, self.limits[name])

    def close(self, now, pending, absent):
        self.advance(now)
        verified = bool(self.limits)
        for name, deadline in self.limits.items():
            try:
                receipt = absent(name)
            except Exception:
                receipt = False
            verified &= receipt is True and now <= deadline
        self.require(number(pending) and pending == 0 and verified)
        self.closed = True


def disposal(names, birth, end, absent):
    """Six sites and the writer share the earliest birth, before the first launch."""
    if len(names) != 7 or len(set(names)) != 7:
        raise ValueError("incomplete cohort")
    book = Copies()
    for name in names:
        book.create(name, birth)
    book.close(end, 0, absent)
    return book.closed
