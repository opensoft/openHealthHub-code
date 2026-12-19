"""PD4.5. An installed historical grant never enables an ordinary operation."""
from installed.run import require
from persistent.exchange import digest
from persistent.peer_case import Peers, effect, reviewed_effect


class History(Peers):
    original = None

    def end(self, release):
        packet, self.packet = self.packet, None
        result = self.relay.handle(0, "end_review", packet=packet if release else None)
        require(release and result["diagnosis_count"] == 1)
        self.revision = result["revision"]
        return self.relay.handle(0, "status", visit=0, revision=self.revision) == "unchanged"

    def current(self):
        if not self.original:
            return super().current()
        # The practice is already inside the authorized native transaction.
        if self.waiting:
            return self.relay.call(self.sites[0], "prior", event=self.job["event"]) is True
        return self.relay.handle(0, "prior", event=self.job["event"]) is True

    def decide(self, payload):
        if self.original:
            import json
            command = json.loads(payload)["command"]
            if command["op"] in ("start", "admit"):
                self.pending = None
                return None
        return super().decide(payload)

    def permitted(self, cmd):
        if cmd["op"] == "history" and self.original:
            return (cmd == {"op": "history", "item": self.job, "prior": self.original["delivery_id"]}
                    and self.current())
        if self.original and cmd["op"] not in ("lease", "vote", "settle"):
            return False
        return super().permitted(cmd)

    def revoked(self, nonce):
        require(self.original is None and self.reviewed and self.query["request_id"] == nonce)
        require(self.committed() and self.current())
        self.original = self.job["event"]
        self.retained = self.relay.handle(0, "preservation")
        self.prior_counts = [self.relay.handle(i, "ledger") for i in range(3)]
        reviewed_effect(self.before[0], self.prior_counts[0])
        require(self.retained and self.prior_counts[1:] == self.before[1:])
        require(self.relay.handle(0, "end_link"))
        require(self.relay.handle(0, "withdraw", visit=0, permitted=False) is None)
        require(self.relay.handle(0, "withdraw", visit=0, permitted=True, wrong=True) is None)
        event = self.bindings[0] | self.relay.handle(0, "withdraw", visit=0, permitted=True)
        row, = self.relay.call(self.sites[0], "sweep")
        require(row["sequence"] == self.job["sequence"]+1 and self.bindings[0] | row["event"] == event)
        require(event["change"]["type"] == "withdrawal" and event["change"]["reason"] == "withdrawn")
        require(event["encounter_ref"] == self.original["encounter_ref"])
        require(sorted(map(digest, event["change"]["targets"])) ==
                sorted(map(digest, self.original["change"]["targets"])))
        self.job = {"event": event, "sequence": row["sequence"]}
        self.attempted = self.finished = False
        self.voted = self.action = None
        require(not self.current())
        return self.job

    def confirm(self, event):
        if not self.original:
            return super().confirm(event)
        require(event == self.job["event"] and self.current())
        self.action = self.relay.call(self.sites[1], "historical_receipt", event=event)
        require(self.action == "review_withdrawal")
        return self.action

    def finish(self):
        if not self.original:
            return super().finish()
        require(self.action == "review_withdrawal" and self.current())
        self.finished = self.relay.handle(0, "finish", accepted=True) == 1
        return self.finished

    def committed(self):
        if not self.original:
            return super().committed()
        event = self.job["event"]
        require(self.finished and self.current() and self.action == "review_withdrawal")
        chart, practice = (self.relay.call(site, "committed_withdrawal", event=event)
                           for site in self.sites[:2])
        require(type(chart) is str and len(chart) == 64 and chart == practice)
        require(self.relay.handle(0, "withdrawn", visit=0)["count"] == 2)
        require(self.relay.handle(0, "preservation") == self.retained)
        require(self.relay.handle(0, "status", visit=0, revision=self.revision) == "hold_for_review")
        require(self.relay.handle(0, "submitted", revision=self.revision) == "review_correction_or_void")
        after = [self.relay.handle(i, "ledger") for i in range(3)]
        require(after[1:] == self.prior_counts[1:])
        effect(self.prior_counts[0], after[0])
        require(after[0]["evidence"] == self.prior_counts[0]["evidence"])
        return {"route_id": event["route_id"], "recipient_id": event["destination_id"],
                    "delivery_id": event["delivery_id"], "event_sha256": digest(event),
                    "action": self.action, "status": "accepted"}

    def handle(self, operation, **fields):
        require(self.completed is None)
        if operation == "revoked":
            return self.revoked(**fields)
        if operation == "authorize_prior":
            require(self.original and not self.current())
            return self.relay.handle(0, "authorize_history", event=self.job["event"],
                                     published=self.original)
        if operation == "withdrawn":
            require(self.original and self.fence_generation == len(self.workers) == 1)
            require(self.committed())
            self.completed = self.test
            return True
        return super().handle(operation, **fields)
