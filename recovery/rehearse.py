"""Installed process-boundary qualification on synthetic sites only."""
import json
import os
from pathlib import Path
import selectors
import sys
import time
from uuid import uuid4
import unittest

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent), str(HERE)]
from installed import run as sites
from installed_cases import InstalledRestart
import qualify
from probe import encoded, receipt
from installed_history import InstalledHistory, InstalledHold
from schedule import await_ready


class RecoveryRelay(sites.Handoff):
    @staticmethod
    def call(site, action, **data):
        if action != "sweep":
            return sites.Handoff.call(site, action, **data)
        sites.launcher.send(site, {"action": "sweep"})
        deadline = time.monotonic()+20
        limit = 4_194_304
        frame = bytearray()
        while len(frame) < limit:
            sites.launcher.wait(site.stdout, selectors.EVENT_READ, deadline)
            part = os.read(site.stdout.fileno(), min(65536, limit-len(frame)))
            sites.require(part)
            frame.extend(part)
            if frame.endswith(b"\n"):
                rows = json.loads(frame)
                sites.require(isinstance(rows, list))
                return rows
        raise RuntimeError("excessive backlog")


class Runbook:
    def __init__(self, peers, binding, hub):
        self.hub = hub
        self.peers = peers
        self.binding = binding
        self.relay = RecoveryRelay(peers)
        self.held = []
        self.uncertain = {}
        self.settled = []
        self.used = []
        self.waiting = {}
        self.voting = False
        self.compared = None

    def worker_loss(self, task):
        # The native sender owns the head row. Lose the worker while
        # that sender awaits its answer, without forwarding to the practice.
        mid = task["event"]["message_id"]
        sites.require(self.relay.handle(0, "start", mid=mid) is True)
        self.lease = self.request("assign", task=task, stop=True)
        self.uncertain[mid] = self.lease
        sites.require(self.relay.handle(0, "finish", accepted=False) == 0)
        self.waiting[mid] = 1

    def unresolved(self, task):
        sites.require(self.request("unresolved", delivery=task["event"]["delivery_id"]) is True)

    def wait_source(self, mid, attempt):
        source = self.peers[0]

        def observe(budget):
            start = time.monotonic()
            sites.launcher.send(source, {"action": "due", "mid": mid, "attempt": attempt})
            return sites.receive(source, min(20, max(0, budget-time.monotonic()+start)))

        await_ready(observe, attempt=attempt)

    def retry(self, task):
        event = task["event"]
        lease = self.uncertain.get(event["message_id"], self.lease)
        sites.require(lease["delivery"] == event["delivery_id"])
        time.sleep(30.1)
        sites.require(self.relay.call(self.peers[1], "absent", event=event) is True)
        delay = self.request("absent", lease=lease)
        attempt = lease["attempt"]
        sites.require(attempt in (1, 2) and delay == 2**attempt)
        time.sleep(delay)
        mid = event["message_id"]
        self.uncertain.pop(mid, None)
        if mid in self.waiting:
            self.wait_source(mid, self.waiting[mid])
        sites.require(self.sweep().count(task) == 1)

    def authorize_commit(self, lease, path):
        outcome = self.request("effect", lease=lease)
        if outcome["result"] != "ok" or outcome["path"] != path:
            return False
        return min(outcome["expires"], lease["expires"])

    def commit_vote(self, lease, path, fence):
        # The practice has checked the bound notification inside its native
        # transaction and is waiting for the final vote on this same pipe.
        self.voting = True
        try:
            if fence:
                self.fence("direct")
            return self.authorize_commit(lease, path)
        finally:
            self.voting = False

    def forward(self, event, boundary, path):
        practice = self.peers[1]
        stop = {"restore": "after", "fence": "ordinary"}.get(boundary, boundary)
        frame = self.relay.frames[0]
        sites.launcher.send(practice, {"action": "crash_receive", "frame": frame,
                                      "boundary": stop, "event": event})
        result = sites.receive(practice, 6)
        if stop == "before":
            sites.require(result == "stopped")
            return False
        sites.require(result == {"vote": "effect"})
        expiry = self.commit_vote(self.lease, path, boundary == "fence")
        sites.launcher.send(practice, expiry)
        response = sites.receive(practice, 6)
        if boundary == "fence":
            sites.require(expiry is False and response == "refused")
            return False
        sites.require(expiry and response == ("recovered" if stop == "after" else "committed"))
        return True

    def check_queue(self, event):
        if not self.held:
            return
        sites.require(sites.authority(self.peers, [self.binding], self.binding))
        for job in self.held:
            sites.require(self.relay.call(self.peers[1], "absent", event=job["event"]) is True)
        sites.require(self.relay.call(self.peers[0], "ready_after_holds",
                                      held=self.held, target=event["message_id"]) is True)

    def deliver(self, task, boundary, direct=None):
        event = task["event"]
        mid = event["message_id"]
        if not direct:
            self.check_queue(event)
        self.lease = direct or self.request("assign", task=task, stop=False)
        path = "direct" if direct else "hub"
        sites.require(self.lease["delivery"] == event["delivery_id"] and self.status()["path"] == path)
        if mid in self.waiting:
            frame = self.relay.call(self.peers[0], "retry", mid=mid, attempt=self.waiting[mid])
        else:
            frame = self.relay.call(self.peers[0], "start", mid=mid)
        sites.require(sites.authority(self.peers, [self.binding], self.binding))
        self.relay.frames[0] = frame
        if not self.forward(event, boundary, path):
            sites.require(self.relay.call(self.peers[1], "absent", event=event) is True)
            sites.require(self.relay.handle(0, "finish", accepted=False) == 0)
            self.uncertain[mid] = self.lease
            self.waiting[mid] = self.waiting.get(mid, 0)+1
            return "refused" if boundary == "fence" else "absent"
        if boundary == "restore":
            self.pause_restore()
        outcome = self.relay.handle(0, "confirm", event=event)
        sites.require(outcome == receipt(task)["action"])
        if boundary == "restore":
            self.request("confirm", task=task)
        else:
            method = "resolve" if boundary == "after" else "complete"
            self.request("settle", lease=self.lease, method=method, task=task)
        sites.require(self.relay.handle(0, "finish", accepted=True) == 1)
        self.waiting.pop(mid, None)
        self.settled.append(task)
        return "accepted"

    def fence(self, successor):
        sites.require(self.request("fence", target=successor) == "paused")

    def coordinator_loss(self):
        sites.require(self.request("restart_paused") == "paused")

    def send(self, sender, task):
        # Exercise a late request by the old sender before authorizing its successor.
        event = task["event"]
        if sender == "direct":
            self.check_queue(event)
        permit = self.request("sender", sender=sender, delivery=event["delivery_id"])
        if sender == "hub":
            sites.require(permit is None)
            return self.deliver(task, "ordinary")
        # Only the native chart scheduler and practice transport handle this path.
        sites.require(sender == "direct" and permit["delivery"] == event["delivery_id"])
        return self.deliver(task, "ordinary", direct=permit)

    def backup(self):
        sites.require(self.request("backup") == "ok")

    def consume(self, task, nonce):
        return self.request("consume", request=nonce, delivery=task["event"]["delivery_id"])

    def review(self, task, visit):
        event = task["event"]
        query = self.relay.handle(0, "begin_review", visit=visit)
        sites.require(query["encounter_ref"] == event["encounter_ref"])
        nonce = query["request_id"]
        sites.require(self.consume(task, nonce) == "ok")
        self.used.append(nonce)
        result = self.relay.handle(0, "read", event=event, request_id=nonce)
        sites.require(self.relay.handle(0, "current", event=event, request_id=nonce) is True)
        sites.require(sites.authority(self.peers, [self.binding], self.binding))
        sites.require(self.status()["path"] == "hub")
        outcome = self.relay.handle(0, "end_review", packet=result["packet"])
        sites.require(outcome["diagnosis_count"] == 1)
        return nonce

    def hold(self, task):
        sites.require(self.request("hold", delivery=task["event"]["delivery_id"]) == "ok")
        self.held.append(task)

    def blocked(self, task):
        return self.request("blocked", delivery=task["event"]["delivery_id"])

    def observe_peers(self):
        source, practice = (self.relay.call(p, "observe", tasks=self.settled, held=self.held)
                            for p in self.peers[:2])
        sites.require(source["receipts"] == practice and len(practice) == len(self.settled))
        sites.require(sorted(source["reads"]) == sorted(self.used))
        return encoded([self.settled, self.held, practice, sorted(source["reads"])])

    def compare(self, mismatch=False):
        self.compared = None
        observed = self.observe_peers()
        result = self.request("compare", tasks=self.settled, held=self.held,
                              reads=self.used, mismatch=mismatch)
        if result == "ok":
            self.compared = observed
        return result

    def resume(self, identity):
        previous, self.compared = self.compared, None
        if previous is not None and self.observe_peers() != previous:
            return self.request("invalidate")
        return self.request("resume", identity=identity)

    def pause_restore(self):
        sites.require(self.request("pause_restore") == "paused")

    def revoke(self):
        sites.require(self.request("revoke") == "paused")
        sites.require(self.relay.handle(0, "end_link") is True)
        sites.require(not sites.authority(self.peers, [self.binding], self.binding))

    def response(self):
        while True:
            result = sites.launcher.receive(self.hub, 25)
            if result != {"ask": "authority"}:
                if isinstance(result, dict) and type(result.get("fault")) is int:
                    print("Stopped at bridge", result["fault"])
                    raise RuntimeError("recovery unavailable")
                return result
            if self.voting:
                vote = self.relay.call(self.peers[0], "authority", binding=self.binding)
            else:
                vote = sites.authority(self.peers, [self.binding], self.binding)
            sites.launcher.send(self.hub, vote is True)

    def request(self, action, **data):
        sites.launcher.send(self.hub, {"action": action, **data})
        return self.response()

    def sweep(self):
        sites.require(sites.authority(self.peers, [self.binding], self.binding))
        rows = self.relay.call(self.peers[0], "sweep")
        return [{"sequence": row["sequence"], "event": self.binding | row["event"]} for row in rows]

    def change(self, visit, kind):
        result = self.relay.call(self.peers[0], "crash_change", visit=visit, kind=kind, boundary="after")
        sites.require(result == "restarted")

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


class Observations(unittest.TestResult):
    def addError(self, test, err):
        if isinstance(err[1], sites.Failure):
            print("Site stop", err[1].stage, err[1].line)
        super().addError(test, err)

    def addSkip(self, test, reason):
        super().addSkip(test, reason)
        self.stop()

    def addExpectedFailure(self, test, err):
        super().addExpectedFailure(test, err)
        self.stop()


def run_cases(suite, order):
    result = Observations()
    result.failfast = True
    cases = unittest.defaultTestLoader.getTestCaseNames(suite)
    sites.require(sorted(order) == cases)
    unittest.TestSuite(suite(name) for name in order).run(result)
    for _, detail in result.failures + result.errors:
        import re
        for unit, line in re.findall(r'/(installed_cases|installed_history|rehearse|run)\.py", line (\d{1,4})', detail):
            print("Stopped at", unit, int(line))
    if (result.testsRun != len(order) or not result.wasSuccessful() or result.skipped
            or result.expectedFailures):
        raise RuntimeError("incomplete recovery run")


def installation(packages, image, suite, order):
    label = "ohh-011-" + uuid4().hex
    with sites.pool() as active:
        peers, bindings = sites.install(active, label, packages, supervise=True)
        files = qualify.upload(("probe.py", "bridge.py", "worker.py"))
        hub = active[label] = sites.launcher.launch(sites.launcher.HUB, image, label,
                                                    "python3", files, "bridge.py")
        sites.launcher.send(hub, bindings[0])
        suite.runbook = Runbook(peers, bindings[0], hub)
        sites.require(suite.runbook.response() == "ready")
        try:
            run_cases(suite, order)
        finally:
            del suite.runbook
    sites.require(all(p.returncode == 0 for p in active.values()))
    print("Verified installed recovery and removal", len(order))


STREAMS = ("test_streams", "test_fence_during_effect")
RESTART = ("test_source_loss", "test_worker_and_receiver", "test_x_restore",
           "test_y_handback", "test_z_revocation")


def exercise(root, image):
    packages = sites.inputs(root)
    installation(packages, image, InstalledRestart, RESTART)
    installation(packages, image, InstalledHistory, STREAMS)
    installation(packages, image, InstalledHold, ("test_due_held_head",))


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
    print("Verified eight installed recovery cases and removal.")
