"""Disposable process controller. Only references cross the Rust boundary."""
import json
import signal
from pathlib import Path
import subprocess
import sys

from probe import Service, check, database, pg, sql, read, send, receipt


def reply(data):
    print(json.dumps(data), flush=True)


def command():
    frame = sys.stdin.readline(4_194_304)
    check(frame.endswith("\n"))
    return json.loads(frame)


class Installed(Service):
    def envelope(self, actor, op, **kwargs):
        if op != "status":
            reply({"ask": "authority"})
            self.unavailable = None if command() is True else "pause"
        return super().envelope(actor, op, **kwargs)

    def interrupt(self, item, boundary):
        revision = self.revision
        if boundary == "before":
            with self.block_write():
                self.submit("source", "admit", item=item)
                self.wait_for_writer()
                self.stop()
        else:
            check(boundary == "after")
            self.stop_before_reply("source", "admit", item=item)
            revision += 1
        check(self.committed() == revision)
        self.open()
        check(self.revision == revision)
        return True

    def assign(self, task, stop):
        delivery = task["event"]["delivery_id"]
        runner = Path(__file__).with_name("worker.py")
        with subprocess.Popen([sys.executable, "-IB", runner], stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as worker:
            try:
                send(worker, list(self.credential("worker")))
                lease = self.worker_request(worker, "acquire", delivery=delivery)["lease"]
                if stop:
                    worker.kill()
                    check(worker.wait(timeout=3) == -signal.SIGKILL)
                else:
                    self.worker_request(worker, "dispatch", lease=lease)
                    check(worker.wait(timeout=3) == 0)
                return lease
            finally:
                if worker.poll() is None:
                    worker.kill()

    def worker_request(self, worker, op, **data):
        frame = self.envelope("worker", op, **data)
        send(worker, frame["payload"])
        frame["signature"] = read(worker)
        send(self.proc, frame)
        result = self.observe()
        check(result["result"] == "ok")
        return result

    def select_sender(self, delivery, sender):
        check(sender in ("direct", "hub"))
        direct = sender == "direct"
        self.denied("worker" if direct else "direct", "acquire", delivery=delivery)
        if not direct:
            return None
        lease = self.ok("direct", "acquire", delivery=delivery)["lease"]
        self.ok("direct", "dispatch", lease=lease)
        return lease

    def compare(self, tasks, reads, mismatch, held):
        proofs = [receipt(task) for task in tasks]
        if mismatch:
            proofs.pop()
        stopped = [task["event"]["delivery_id"] for task in held]
        return self.call("operator", "compare", intents=tasks+held, receipts=proofs,
                         consumed=reads, held=stopped)["result"]

    def control(self, action, fields):
        if action == "fence":
            return self.ok("operator", "fence", **fields)["path"]
        if action == "restart_paused":
            self.restart()
            return self.status()["path"]
        if action == "sender":
            return self.select_sender(**fields)
        if action == "compare":
            return self.compare(**fields)
        if action == "hold":
            return self.ok("operator", "hold", **fields)["result"]
        if action == "blocked":
            return self.call("direct", "acquire", **fields)["result"]
        if action == "consume":
            return self.call("destination", "consume", **fields)["result"]
        if action == "invalidate":
            self.ok("operator", "pause")
            return "denied"
        if action == "resume":
            check(fields["identity"] in ("approver", "operator"))
            return self.call(fields["identity"], "resume")["result"]
        if action == "revoke":
            return self.ok("source", "revoke")["path"]
        if action == "backup":
            return self.ok("operator", "backup")["result"]
        if action == "pause_restore":
            self.ok("operator", "pause")
            self.ok("operator", "restore")
            self.restart()
            return self.status()["path"]
        raise ValueError("unknown rehearsal command")

    def handle(self, data):
        action = data.pop("action")
        if action == "assign":
            return self.assign(**data)
        if action == "unresolved":
            self.restart()
            self.denied("worker", "acquire", delivery=data["delivery"])
            return True
        if action == "absent":
            return self.ok("destination", "absent", **data)["delay"]
        if action == "effect":
            outcome = self.call("destination", "effect", **data)
            return {k: outcome[k] for k in ("result", "path", "expires")}
        if action == "confirm":
            return self.ok("destination", "confirm", proof=receipt(data["task"]))["receipts"]
        if action == "settle":
            return self.ok("destination", data["method"], lease=data["lease"],
                           proof=receipt(data["task"]))["receipts"]
        if action == "status":
            return self.status()
        if action == "interrupt":
            return self.interrupt(**data)
        if action == "admit":
            return self.call("source", "admit", **data)["result"]
        if action == "restart":
            identity = "SELECT system_identifier FROM pg_control_system()"
            original = sql(identity)
            revision = self.committed()
            pg("stop")
            check(not self.responsive())
            pg("start")
            self.restart()
            return original == sql(identity) and revision == self.committed() == self.revision
        return self.control(action, data)


def main():
    subprocess.run([sys.executable, "-IB", "/retention.py"], check=True, stdout=subprocess.DEVNULL)
    database()
    peer = Installed(command())
    try:
        peer.provision()
        peer.activate()
        reply("ready")
        for line in sys.stdin:
            reply(peer.handle(json.loads(line)))
    finally:
        peer.close()
        pg("stop")


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        trace = error.__traceback__
        position = 0
        while trace:
            if Path(trace.tb_frame.f_code.co_filename).name == "bridge.py":
                position = trace.tb_lineno
            trace = trace.tb_next
        reply({"fault": position})
        raise SystemExit(1) from None
