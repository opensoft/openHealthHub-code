"""Compare a package upgrade with independent native chart and practice evidence."""
import ast
import secrets
import session
import time

import compatibility
import console13
import drill
import installed_check
import release_pair
import rollback
import seal
import target
from rehearse import receipt

RUNS = (("revoked", "revoked"), ("compatible", "coordinated"))
STAGES = ("prepare", "drain", "checkpoint", "migrate", "activate", "verify", "handback")
check = target.check
COORDINATED = "coordinated"
REVOKED = "revoked"
PAUSED = "paused"
DENIED = "denied"
INSPECT = """
home = root/"exchange"
stamp = (home/"data/global/pg_control").read_bytes()[:8].hex()
out({"owner": digest((home/"owner").read_bytes()), "cluster": digest(stamp.encode()),
     "witness": digest((home/"journal/witness").read_bytes()),
     "checkpoint": digest((home/"journal/checkpoint").read_bytes())})
"""


def clock():
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME)//1_000_000


def population(row):
    expected = {"jobs": 4, "receipts": 1, "consumed": 1, "queued": 1, "uncertain": 1, "held": 1,
                "revoked": True, "attempts": [1, 1, 0, 0], "migrated": True}
    check(all(seal.encode(row[name]) == seal.encode(value)
              for name, value in expected.items()), "different work inventory")


def ledger(report, receipts, pending):
    expected = {"receipts": receipts, "accepted": receipts, "outbound": pending, "billing": 0,
                "batches": 0}
    check(all(report[k] == value for k, value in expected.items()), "independent counts")


def reconcile(source, practice, requests):
    check(source["receipts"] and source["receipts"] == practice, "native disagreement")
    check(sorted(source["reads"]) == sorted(requests), "consumed reads")
    return {"source": seal.digest_of(seal.encode(source["receipts"])),
            "practice": seal.digest_of(seal.encode(practice)), "requests": len(requests),
            "messages": seal.digest_of(seal.encode(sorted(practice))),
            "reads": seal.digest_of(seal.encode(sorted(source["reads"]))),
            "receipts": len(practice)}


def compare_reports(actual, expected):
    check(seal.encode(actual) == seal.encode(expected), "mismatched observation")


def failed_health(console):
    # Keep the participant at its real prior generation and request candidate readiness.
    previous = console.plan["from"]["generation"]
    report = console.plan["to"] | {"generation": previous}
    before = console.target.snapshot()
    result = console.command("health", report, refuse=True)
    check(result == {"error": "generation"} and console.target.quiet(), "health check")
    check(before == console.target.snapshot(), "changed target")
    return "failed"


class Work(drill.Live):
    defer = False

    def request(self, action, **data):
        if action == "consume":
            return self.call("destination", action, **data)["result"]
        if action == "settle" and self.defer:
            # The receiver committed and the source can acknowledge that exact outcome.
            # The service has lost the reply. Do not send the request again.
            return None
        return super().request(action, **data)

    def preserved(self):
        return self.ledger(), self.relay.handle(0, "preservation")

    def evidence(self, other=()):
        source, practice = (self.relay.call(site, "observe", tasks=self.settled, held=list(other))
                            for site in self.peers[:2])
        return reconcile(source, practice, self.used)

    def populate_revoked(self):
        self.kill_chart(1, "after")
        item, = self.sweep()
        check(self.admit(item) == "ok", "uncertain")
        check(self.deliver(item, "before") == "absent", "dispatch")
        for visit in (2, 3):
            self.kill_chart(visit, "after")
        waiting = self.sweep()
        check(len(waiting) == 3 and waiting[0] == item, "outbox")
        for task in waiting[1:]:
            check(self.admit(task) == "ok", "queue")
        self.ok("operator", "pause")
        self.ok("operator", "hold", delivery=waiting[-1]["event"]["delivery_id"])
        self.evidence(waiting)
        self.ok("source", "revoke")
        check(self.relay.handle(0, "end_link") is True and not self.current(), "authority")
        ledger(self.ledger(), 1, 3)

    def populate(self, case):
        self.ok("operator", "backup")
        if case == REVOKED:
            self.populate_revoked()
        else:
            if case == COORDINATED:
                self.kill_chart(1, "after")
                item, = self.sweep()
                check(self.admit(item) == "ok", "late")
                self.defer = True
                check(self.deliver(item, "after") == "accepted", "late effect")
            self.ok("operator", "pause")
            ledger(self.ledger(), 2 if self.defer else 1, 0)
            self.evidence()
        ready = self.status()
        check(ready["path"] == PAUSED and ready["receipts"] == 1, "fence")
        self.stop()
        self.baseline = self.operator.view(INSPECT) | {k: ready[k] for k in
                        ("decisions", "expires", "revision", "jobs", "generation")} | {"paused": True}
        self.baseline["paths"] = ["hold"] if case == REVOKED else [case, "hold"]

    def enter(self, client, action, reports, decision=None):
        check(not self.hub, "duplicate process")
        if action != COORDINATED:
            if not hasattr(self, "legacy"):
                self.legacy = self.envelope
            anchor = seal.digest_of(seal.encode(client.plan))
            def signed(*args):
                return session.wrap(self.legacy(*args), anchor, reports["generation"], self.key("master"))
            self.envelope = signed
        self.hub = client.open(action, reports, decision)
        self.row = target.read(self.hub)
        return self.row

    def decision(self, console, action):
        health = self.health
        check(self.current(), "independent current votes")
        evidence = self.evidence()
        change = console.plan
        observations = evidence | {"transition": change["identity"], "target": self.operator.identity,
                                   "issued": clock(), "recovery": 1, "configuration": 1,
                                   "generation": change["to"]["generation"], "health": health,
                                   "plan": seal.digest_of(seal.encode(change)), "action": action}
        boot = {"principals": {name: self.key(name) for name in rollback.ROLES}}
        return {"observations": observations, "votes": rollback.attest(observations, boot)}

    def reverse(self, console, case):
        report = console.plan["to"]
        if case == COORDINATED:
            self.health = failed_health(console)
        else:
            client = report | {"generation": console.plan["from"]["generation"]}
            result = console.command("probe", report, client, refuse=True)
            check(result == {"error": "generation"} and self.operator.quiet(), "startup failure")
            self.health = "failed"
        before = self.operator.snapshot()
        console.command(case, report, {}, refuse=True)
        bad = self.decision(console, case)
        bad["votes"].pop("destination")
        console.command(case, report, bad, refuse=True)
        incompatible = self.decision(console, COORDINATED)
        packet = incompatible["observations"]
        packet["configuration"] = 2
        boot = {"principals": {name: self.key(name) for name in rollback.ROLES}}
        incompatible["votes"] = rollback.attest(packet, boot)
        console.command(COORDINATED, report, incompatible, refuse=True)
        check(self.operator.snapshot() == before, "unverified return")
        check(self.operator.quiet(), "unsafe return")
        if case == COORDINATED:
            console.command("compatible", report, self.decision(console, "compatible"), refuse=True)
            self.enter(console, case, report, self.decision(console, case))
            self.ok("operator", "restore")
            status = target.read(self.hub)
            self.stop()
        else:
            status = console.command(case, report, self.decision(console, case))
        check(status == {"action": case, "generation": 2 if case == COORDINATED else 1,
                         "paused": True}, "returned status")

    def reconcile_return(self, case):
        check(self.call("approver", "resume")["result"] == DENIED, "unverified resume")
        self.evidence()
        if case == COORDINATED:
            proof = receipt(self.settled[-1])
            check(self.ok("destination", "confirm", proof=proof)["receipts"] == 2, "late proof")
            check(self.call("destination", "confirm", proof=proof)["result"] == DENIED, "duplicate")
        observations = self.evidence()
        self.ok("operator", "compare", intents=self.settled,
                receipts=[receipt(task) for task in self.settled], held=[], consumed=self.used)
        compare_reports(self.evidence(), observations)
        versioned = self.envelope
        self.envelope = self.legacy
        try:
            stale = self.call("approver", "resume")
            check(stale["result"] == DENIED and stale["path"] == PAUSED, "stale client")
        finally:
            self.envelope = versioned
        check(self.ok("approver", "resume")["path"] == "hub", "paused")
        row = self.status()
        check(row["receipts"] == len(self.settled) and row["consumed"] == 1, "commitments")
        self.check_deliveries()
        compare_reports(self.evidence(), observations)
        ledger(self.ledger(), len(self.settled), 0)

    def check_deliveries(self):
        for task in self.settled:
            check(self.admit(task) == "known", "duplicate acceptance")
            for actor in ("worker", "direct"):
                result = self.call(actor, "acquire", delivery=task["event"]["delivery_id"])
                check(result["result"] == DENIED, "duplicate send")


def actual_inventory(machine, generation):
    # The prior installation verified every stopped member against the approved manifest.
    check(machine.inventory(), "observed prior installation")
    module = ast.parse(machine.files[seal.ADMIN+"__init__.py"])
    version, = [node.value.value for node in module.body if isinstance(node, ast.Assign)
                and getattr(node.targets[0], "id", None) == "__version__"]
    manifest = seal.digest_of(seal.encode(machine.metadata))
    contracts = machine.metadata["contracts"]
    pins = {key: contracts[key] for key in seal.CONTRACTS}
    versions = {"facts": "2.0", "link": "1.0", "profile": "openchart-billing-v1"}
    check(contracts == pins | versions, "unsupported peer contract")
    observed = machine.view("""
import subprocess
binary = root/"exchange/release/bin/recovery"
version = subprocess.check_output(["/usr/lib/postgresql/15/bin/postgres","--version"])
out([digest(binary.read_bytes()), version.decode().split()[2]])
""")
    return {"target": machine.identity, "generation": generation, "service": observed[0],
            "database": [observed[1], 1, 0], "configuration": machine.plan["version"],
            "contracts": pins, "peers": drill.dependencies(),
            "participant": manifest, "adapters": manifest,
            "administration": [version, machine.metadata["inputs"]["frappe"]]}


def upgrade(path, delta, case, approval):
    machine = path.operator
    meta, _ = release_pair.verify(*delta)
    inventory = actual_inventory(machine, path.baseline["generation"])
    plan = compatibility.plan(meta, inventory, machine.identity, path.baseline, secrets.token_hex(32),
                              clock(), approval)
    console = console13.Console(machine, delta, plan, approval)
    installed_check.verify_moves(console, path, case)
    return console
