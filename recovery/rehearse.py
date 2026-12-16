"""Installed process-boundary qualification on synthetic sites only."""
from pathlib import Path
import sys
import time
from uuid import uuid4
import unittest

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent), str(HERE)]
from installed import run as sites
from installed_cases import InstalledRestart
import qualify


class Runbook:
    def __init__(self, peers, binding, hub):
        self.hub = hub
        self.peers = peers
        self.binding = binding
        self.relay = sites.Handoff(peers)

    def worker_loss(self, task):
        self.lease = self.request("assign", task=task, stop=True)

    def unresolved(self, task):
        sites.require(self.request("unresolved", delivery=task["event"]["delivery_id"]) is True)

    def retry(self, task):
        event = task["event"]
        sites.require(self.lease["delivery"] == event["delivery_id"])
        time.sleep(30.1)
        sites.require(self.relay.call(self.peers[1], "absent", event=event) is True)
        delay = self.request("absent", lease=self.lease)
        sites.require(delay == 2)
        time.sleep(delay)
        if getattr(self, "source_wait", False):
            # The installed chart's own scheduler has a longer, independent delay.
            time.sleep(30)
        sites.require(self.sweep() == [task])

    def deliver(self, task, boundary):
        event = task["event"]
        self.lease = self.request("assign", task=task, stop=False)
        procedure = "retry" if getattr(self, "source_wait", False) else "start"
        frame = self.relay.call(self.peers[0], procedure, mid=event["message_id"])
        sites.require(sites.authority(self.peers, [self.binding], self.binding))
        self.relay.frames[0] = frame
        if boundary == "ordinary":
            sites.require(self.relay.handle(0, "deliver") is True)
        else:
            action = self.relay.call(self.peers[1], "crash_receive", frame=frame,
                                     boundary=boundary, event=event)
            if boundary == "before":
                sites.require(action == "stopped")
                sites.require(self.relay.call(self.peers[1], "absent", event=event) is True)
                sites.require(self.relay.handle(0, "finish", accepted=False) == 0)
                self.source_wait = True
                return "absent"
            sites.require(action == "read_final_facts")
        sites.require(self.relay.handle(0, "confirm", event=event) == "read_final_facts")
        method = "resolve" if boundary == "after" else "complete"
        self.request("settle", lease=self.lease, method=method, task=task)
        sites.require(self.relay.handle(0, "finish", accepted=True) == 1)
        self.source_wait = False
        return "accepted"

    def response(self):
        while True:
            result = sites.launcher.receive(self.hub, 25)
            if result != {"ask": "authority"}:
                if isinstance(result, dict) and type(result.get("fault")) is int:
                    print("Stopped at bridge", result["fault"])
                    raise RuntimeError("recovery unavailable")
                return result
            sites.launcher.send(self.hub, sites.authority(self.peers, [self.binding], self.binding))

    def request(self, action, **data):
        sites.launcher.send(self.hub, {"action": action, **data})
        return self.response()

    def sweep(self):
        sites.require(sites.authority(self.peers, [self.binding], self.binding))
        rows = self.relay.call(self.peers[0], "sweep")
        return [{"sequence": 1, "event": self.binding | row} for row in rows]

    def status(self):
        return self.request("status")

    def admit(self, item):
        return self.request("admit", item=item)

    def hub_loss(self, item, boundary):
        sites.require(self.request("interrupt", item=item, boundary=boundary) is True)

    def restart_database(self):
        sites.require(self.request("restart") is True)

    def ledger(self):
        return self.relay.handle(0, "ledger")

    def kill_chart(self, visit, when):
        result = self.relay.call(self.peers[0], "crash_sign", visit=visit, boundary=when)
        sites.require(result == "restarted")


def exercise(root, image):
    packages = sites.inputs(root)
    label = "ohh-011-" + uuid4().hex
    with sites.pool() as active:
        peers, bindings = sites.install(active, label, packages, supervise=True)
        files = qualify.upload(("probe.py", "bridge.py", "worker.py"))
        hub = active[label] = sites.launcher.launch(sites.launcher.HUB, image, label,
                                                    "python3", files, "bridge.py")
        sites.launcher.send(hub, bindings[0])
        InstalledRestart.runbook = Runbook(peers, bindings[0], hub)
        sites.require(InstalledRestart.runbook.response() == "ready")
        result = unittest.TestResult()
        unittest.defaultTestLoader.loadTestsFromTestCase(InstalledRestart).run(result)
        for _, detail in result.failures + result.errors:
            import re
            for unit, line in re.findall(r'/(installed_cases|rehearse|run)\.py", line (\d{1,4})', detail):
                print("Stopped at", unit, int(line))
        sites.require(result.testsRun == 2 and result.wasSuccessful() and not result.skipped)
    sites.require(all(p.returncode == 0 for p in active.values()))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("expected pinned private inputs")
    try:
        base = qualify.delivery.build("recovery")
        qualify.delivery.preflight(base)
        exercise(Path(sys.argv[1]).resolve(strict=True), base)
    except sites.Failure as failure:
        print("Stopped at", failure.stage, failure.line)
        raise SystemExit(1) from None
    except Exception:
        raise SystemExit("installed recovery verification failed") from None
    print("Verified installed source recovery and removal.")
