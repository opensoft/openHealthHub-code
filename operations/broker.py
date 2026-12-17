"""Enforce the operator sequence against separate role signers and native histories."""
import monitor
from intake import CleanupHeld
from procedures import BEGIN, RECOVERY, END
from telemetry import number, pause, require

RECEIPT = "receipt"
RETURN = "coordinated"
PAUSED = "paused"
DENIED = "denied"
STORAGE = "storage"
OPERATOR = "operator"
APPROVER = "approver"
DESTINATION = "destination"


class Order:
    def __init__(self, cause):
        require(cause in RECOVERY)
        self.cause = cause
        self.chosen = (*BEGIN, *RECOVERY[cause], END)
        self.completed = []

    def accept(self, step):
        index = len(self.completed)
        require(index < len(self.chosen) and step == self.chosen[index])
        self.completed.append(step)

    def finish(self, diagnosis):
        require(self.cause == diagnosis and tuple(self.completed) == self.chosen)


def native(observed, expected, *, pending=0):
    require(number(observed["outbound"]) == number(pending, 1))
    for key in ("accepted", "receipts", "billing", "batches"):
        count = expected if key in ("accepted", "receipts") else 0
        require(number(observed[key]) == count)


def interrupt(machine):
    # Controller fault only. No monitoring operation can issue this.
    require(machine.view("""
import subprocess
tool = '/usr/lib/postgresql/15/bin/pg_ctl'
p = subprocess.run([tool, '-D', root/'exchange/data', '-m', 'fast', '-w', 'stop'],
                   timeout=14, capture_output=True, check=False)
out(p.returncode == 0)
""") is True)


def stopped(path):
    from target import stop_client
    process, path.hub = path.hub, None
    with process:
        try:
            failed_request(path, process)
        except (AssertionError, OSError):
            require(stop_client(process, 30) == 1)
        else:
            raise ValueError("storage remained available")


def failed_request(path, process):
    path.hub = process
    try:
        path.status()
    finally:
        path.hub = None


class Broker:
    def __init__(self, path, cause, delta, approval):
        import seal
        self.path = path
        self.cause = cause
        self.machine = path.operator
        self.binary = self.machine.metadata["sha256"][seal.BINARY]
        self.delta, self.approval = delta, approval
        self.others = path.other_ledgers()
        self.published = False
        self.rejected = 0
        self.count = 0
        self.pending = 0
        self.routes = []

    def measure(self):
        import rehearsal
        actual = self.path.ledger()
        native(actual, self.count, pending=self.pending)
        lease = self.path.lease if self.count > 1 else {"expires": 0}
        return monitor.observe(self.machine, self.binary, self.path.current(), self.path.status,
                               published=self.published, rejected=self.rejected,
                               commitments=actual["receipts"], expiry=lease["expires"],
                               now=rehearsal.clock())

    def route(self, expected):
        row = self.measure()
        require(row["route"] == expected and row["alive"] and row["storage"] and
                row["authority"] is self.path.current())
        self.routes.append(expected)
        return row

    def configure(self):
        require(self.machine.empty() and self.machine.quiet())
        self.machine.provision(self.path.binding)
        require(self.machine.command("preflight")["schema"] == 1)
        require(self.machine.empty())

    def install(self):
        self.machine.command("apply")
        require(self.machine.inventory() and self.machine.quiet())

    def start(self):
        ready = self.path.open()
        require(ready["path"] == PAUSED and ready["decisions"] == 0 and
                ready["jobs"] == 0 and ready["receipts"] == 0)
        require(self.path.call(APPROVER, "publish")["result"] == DENIED)
        self.rejected += 1
        require(self.route("disabled")["rejected"] == 1)

    def draft(self):
        require(self.path.ok("editor", "draft")["path"] == PAUSED)

    def source(self):
        require(self.path.ok("source", "grant")["path"] == PAUSED)

    def destination(self):
        require(self.path.ok(DESTINATION, "grant")["path"] == PAUSED)

    def publish(self):
        require(self.path.ok(APPROVER, "publish")["path"] == "hub")
        self.published = True
        require(self.route("idle")["authority"])

    def send_once(self, late):
        self.path.kill_chart(self.count, "after")
        task, = self.path.sweep()
        require(self.path.admit(task) == "ok")
        self.pending = 1
        require(self.route("active")["authorized"] == 1)
        self.path.defer = late
        require(self.path.deliver(task, "after" if late else "ordinary") == "accepted")
        self.count += 1
        self.pending = 0
        native(self.path.ledger(), self.count)
        require(self.path.other_ledgers() == self.others)
        require(not self.path.sweep() and self.path.status()["receipts"] == 1)
        return task

    def exchange(self):
        self.task = self.send_once(False)
        require(self.route("idle")["progress"] == 1)

    def review(self):
        self.path.review(self.task, 0)
        self.reviewed = self.path.status()["consumed"]
        require(self.reviewed == 1 and self.path.evidence()["requests"] == 1)

    def backup(self):
        self.path.ok(OPERATOR, "backup")
        require(self.machine.view("out((root/'exchange/journal/checkpoint').is_file())"))

    def disturb(self):
        if self.cause == RECEIPT:
            self.send_once(True)
        elif self.cause == "authority":
            require(self.path.relay.handle(0, "end_link") is True and not self.path.current())
            require(self.path.call(OPERATOR, "backup")["result"] == DENIED)
            self.rejected += 1
        elif self.cause == "service":
            self.path.stop()
            require(self.machine.quiet())
        else:
            require(self.cause == STORAGE)
            interrupt(self.machine)

    def watch(self):
        import stations
        prior = self.path.preserved()
        self.disturb()
        self.before = self.path.preserved()
        require(self.before[1] == prior[1])
        require(self.cause == RECEIPT or self.before[0] == prior[0])
        try:
            view, self.alert = stations.watch(self.measure, self.cause)
            return view
        except Exception as fault:
            if self.path.hub is not None:
                self.fence_on_loss(fault)
            raise

    def fence_on_loss(self, fault):
        try:
            self.emergency()
        except Exception:
            if isinstance(fault, CleanupHeld):
                raise CleanupHeld() from None
            raise

    def restart(self):
        require(self.machine.inventory() and self.machine.quiet())
        ready = self.path.open()
        require(ready["receipts"] == 1 and ready["consumed"] == 1)
        require(self.machine.executable() == self.binary)

    def emergency(self):
        pause(self.path)
        require(self.path.status()["path"] == PAUSED)

    def pause(self):
        self.emergency()
        self.route(PAUSED)

    def hold(self):
        if self.cause == STORAGE:
            stopped(self.path)
        else:
            require(self.path.status()["path"] == PAUSED)
            self.path.stop()
        require(self.machine.quiet())

    def inspect(self):
        import rehearsal
        ready = self.path.status()
        require(ready["path"] == PAUSED and ready["receipts"] == 1 and ready["jobs"] == 2)
        require(self.path.evidence()["receipts"] == 2)
        self.path.stop()
        keys = ("decisions", "expires", "revision", "jobs", "generation")
        prior = {k: ready[k] for k in keys}
        self.path.baseline = self.machine.view(rehearsal.INSPECT) | prior | {
            "paused": True, "paths": [RETURN, "hold"]}

    def upgrade(self):
        import rehearsal
        self.console = rehearsal.upgrade(self.path, self.delta, RETURN, self.approval)

    def restore(self):
        self.path.reverse(self.console, RETURN)

    def rollback(self):
        source, target = self.console.plan["from"], self.console.plan["to"]
        self.console.command("start", target, refuse=True)
        self.console.command("earlier", source, refuse=True)
        self.console.command("earlier", source | {"generation": 3}, refuse=True)
        reports = source | {"generation": 3, "database": target["database"]}
        ready = self.path.enter(self.console, "earlier", reports)
        require(ready["path"] == PAUSED and ready["generation"] == 2)
        require(self.machine.executable() == self.binary)

    def compare(self):
        from rehearse import receipt
        require(self.path.call(APPROVER, "resume")["result"] == DENIED)
        self.observed = self.path.evidence()
        proofs = [receipt(item) for item in self.path.settled]
        require(self.path.ok(DESTINATION, "confirm", proof=proofs[-1])["receipts"] == 2)
        require(self.path.call(DESTINATION, "confirm", proof=proofs[-1])["result"] == DENIED)
        self.path.ok(OPERATOR, "compare", intents=self.path.settled, receipts=proofs,
                     held=[], consumed=self.path.used)
        require(self.path.evidence() == self.observed)

    def resume(self):
        require(self.path.ok(APPROVER, "resume")["path"] == "hub")
        ready = self.path.status()
        require(ready["receipts"] == self.count and ready["consumed"] == 1)
        self.path.check_deliveries()
        require(self.path.evidence() == self.observed)
        self.path.stop()

    def dispose(self):
        require(self.machine.quiet() and self.path.preserved() == self.before)
        require(self.path.other_ledgers() == self.others)
        ledger = self.path.ledger()
        native(ledger, self.count)
        return {k: ledger[k] for k in ("accepted", "receipts", "billing", "batches", "outbound")}
