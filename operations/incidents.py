"""One incident per cause, retained across gaps until recovery is observed."""
STALL_AT = 30000


class Incidents:
    def __init__(self):
        self._healthy = {}
        self._since = None
        self._work = None
        self._stuck = None
        self.begin()

    def begin(self):
        self._opened = []
        self._cleared = []

    def observe(self, cause, fault, verified=True):
        if fault:
            if cause not in self._healthy:
                self._opened.append(cause)
            self._healthy[cause] = 0
        elif cause in self._healthy:
            self._healthy[cause] = self._healthy[cause]+1 if verified else 0
            if self._healthy[cause] == 2:
                self._cleared.append(cause)
                del self._healthy[cause]

    def gap(self, stale):
        self._since = None
        for cause in self._healthy:
            self._healthy[cause] = 0
        if stale:
            self.observe("observation", True)

    def queue(self, now, data, ready):
        eligible = ready and data["route"] == "active" and data["queued"] and data["authorized"]
        if not eligible:
            self._since = None
        elif self._since is None or self._work != data["progress"]:
            self._since = now
        self._work = data["progress"]
        stalled = self._since is not None and now-self._since >= STALL_AT
        healthy = ready and data["route"] in ("idle", "active") and not data["uncertain"]
        if stalled:
            self._stuck = self._work
        recovered = not data["queued"] or self._stuck is not None and self._work > self._stuck
        self.observe("stall", stalled, healthy and recovered)

    def update(self, now, data):
        self.observe("observation", False)
        self.observe("service", not data["alive"])
        self.observe("authority", not data["authority"])
        self.observe("storage", not data["storage"])
        ready = data["alive"] and data["authority"] and data["storage"]
        self.observe("receipt", bool(data["uncertain"]), ready)
        self.observe("cleanup", data["disposal"] == "failed", data["disposal"] == "verified")
        self.queue(now, data, ready)

    def events(self):
        return {"incidents": sorted(self._healthy), "opened": sorted(self._opened),
                "cleared": sorted(self._cleared)}
