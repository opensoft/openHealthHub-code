"""Acceptance against independent installed synthetic peers. No stored credentials."""
from pathlib import Path
import sys
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import seal
from test_release import require_module


def require(condition, category):
    if not condition:
        raise AssertionError(category)


def transaction(target, path):
    ready = path.open()
    require(ready["path"] == "paused" and ready["decisions"] == 0 and
            ready["jobs"] == 0 and ready["receipts"] == 0, "initial state")
    require(path.call("approver", "publish")["result"] == "denied", "early approval")
    path.ok("editor", "draft")
    path.ok("source", "grant")
    require(path.status()["path"] == "paused", "one-sided grant")
    path.ok("destination", "grant")
    require(path.status()["path"] == "paused", "automatic publication")
    path.ok("approver", "publish")
    require(path.status()["path"] == "hub", "publication")
    require(target.executable() == target.metadata["sha256"][seal.BINARY], "running identity")
    before = path.ledger()
    untouched = path.other_ledgers()
    path.kill_chart(0, "after")
    item, = path.sweep()
    require(path.admit(item) == "ok", "source acceptance")
    require(path.deliver(item, "ordinary") == "accepted", "delivery")
    after = path.ledger()
    for name in ("accepted", "receipts"):
        require(after[name] == before[name]+1, "unexpected commitment count")
    for name in ("billing", "batches"):
        require(after[name] == before[name], "clinical boundary")
    require(path.other_ledgers() == untouched, "unintended recipient")
    require(after["outbound"] == 0 and not path.sweep() and path.status()["receipts"] == 1,
            "incomplete transfer")
    return item


def refuse_changes(target):
    before = target.snapshot()
    for category in ("missing", "wrong", "signature", "signer", "digest", "artifact",
                     "target", "keys", "configuration", "cross-site"):
        failure = target.negative(category)
        require(failure == {"error": target.expected(category)}, "unscoped refusal " + category)
        require(target.snapshot() == before and target.quiet(), "effect before approval")
    require(target.command("preflight") == {"version": seal.VERSION, "schema": 1,
            "state": "planned", "purpose": "billing", "release": target.trust["digest"],
            "plan": seal.digest_of(seal.encode(target.plan))}, "invalid preflight")
    require(target.snapshot() == before and target.quiet(), "preflight changed target")


def installed(target, path):
    require(target.empty(), "occupied")
    refuse_changes(target)
    observed = target.command("apply")
    require(observed == {"version": seal.VERSION, "schema": 1, "state": "installed"},
            "offline setup")
    require(target.quiet() and target.inventory(), "installed inventory")
    item = transaction(target, path)
    path.stop()
    require(target.quiet(), "surviving worker")
    return item


class Fresh(unittest.TestCase):
    def test_two_fresh_targets(self):
        drill = require_module(self, "drill")
        records = drill.run(PEERS, installed)
        self.verify_records(records)

    def verify_records(self, records):
        self.assertEqual(len(records), 2)
        left, right = records
        self.assertTrue(left["keys"].isdisjoint(right["keys"]), "shared credential")
        for key in ("target", "ledger", "witness", "peer", "scope"):
            self.assertEqual(len({record[key] for record in records}), 2, "shared resource")
        for key in ("manifest", "release", "executable"):
            self.assertEqual(len({record[key] for record in records}), 1, "different release")
        self.assertTrue(all(record["removed"] for record in records))


if __name__ == "__main__":
    PEERS = Path(sys.argv.pop()).resolve(strict=True)
    unittest.main()
