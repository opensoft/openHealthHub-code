"""Black-box gate for the new executable on a disposable cluster."""
import json
from pathlib import Path
import subprocess
import unittest

import probe


TABLE = "public.exchange_upgrade_v1"


class Migration(unittest.TestCase):
    def setUp(self):
        self.peer = probe.Service(probe.new_route())
        self.addCleanup(self.cleanup)
        self.peer.provision()
        self.peer.activate()
        self.jobs = [probe.item(self.peer.binding) for _ in range(4)]
        for job in self.jobs:
            self.peer.ok("source", "admit", item=job)
        for position in range(2):
            mid = self.jobs[position]["event"]["delivery_id"]
            lease = self.peer.ok("worker", "acquire", delivery=mid)["lease"]
            self.peer.ok("worker", "dispatch", lease=lease)
            if not position:
                self.peer.ok("destination", "effect", lease=lease)
                self.peer.ok("destination", "complete", lease=lease, proof=probe.receipt(self.jobs[0]))
                self.read_id = probe.ident()
                self.peer.ok("destination", "consume", delivery=mid, request=self.read_id)
        self.peer.ok("operator", "backup")
        self.peer.ok("operator", "pause")
        self.peer.ok("operator", "hold", delivery=self.jobs[3]["event"]["delivery_id"])
        self.plan = {"plan": "de"*32, "generation": 2, "revision": self.peer.revision, "apply": True}
        self.peer.stop()

    def cleanup(self):
        self.peer.close()
        probe.sql("DROP TABLE IF EXISTS "+TABLE)

    def ask(self, *, refuse=False, **changes):
        packet = b"".join(probe.encoded(v)+b"\n" for v in (self.peer.boot, self.plan | changes))
        result = subprocess.run([probe.RUNNER, "upgrade"], input=packet,
                                capture_output=True, timeout=10, check=False)
        self.assertFalse(result.stderr)
        self.assertEqual(result.returncode, int(refuse), "upgrade protocol")
        if refuse:
            self.assertEqual(result.stdout, b"")
            return None
        return json.loads(result.stdout)

    def test_upgrade_and_replay(self):
        before = Path("witness").read_bytes()
        self.assertFalse(self.ask(apply=False)["migrated"])
        self.assertEqual(probe.sql("SELECT to_regclass('"+TABLE+"') IS NULL"), "t")
        row = self.ask()
        self.assertTrue(row["migrated"])
        self.assertEqual(row["attempts"], [1, 1, 0, 0])
        self.assertFalse(row["revoked"])
        for field in ("queued", "uncertain", "held", "consumed", "receipts"):
            self.assertEqual(row[field], 1)
        xid = probe.sql("SELECT xmin FROM "+TABLE)
        probe.pg("stop")
        probe.pg("start")
        self.assertEqual(self.ask(), row)
        self.assertEqual(probe.sql("SELECT xmin FROM "+TABLE), xid)
        self.assertEqual(before, Path("witness").read_bytes())
        self.assertEqual(probe.sql("SELECT count(*) FROM "+TABLE), "1")
        self.assertNotIn(self.peer.binding["tenant_id"], str(row))

    def test_conflicting_plan(self):
        self.ask()
        for change in ({"generation": 4}, {"revision": 0}, {"plan": "cc"*32},
                       {"plan": "00"*32}, {"extra": True}):
            self.ask(refuse=True, **change)
        probe.sql("INSERT INTO "+TABLE+" SELECT * FROM "+TABLE)
        self.ask(refuse=True)

    def test_restore_keeps_upgrade(self):
        self.ask()
        self.peer.open()
        self.peer.ok("operator", "restore")
        self.peer.stop()
        self.assertEqual(self.ask(apply=False)["generation"], 2)
        self.assertEqual(probe.sql("SELECT count(*) FROM "+TABLE), "1")

    def test_revoked_and_missing_checkpoint(self):
        self.peer.open()
        self.peer.ok("source", "revoke")
        self.plan["revision"] = self.peer.revision
        self.peer.stop()
        self.assertTrue(self.ask()["revoked"])
        Path("checkpoint").unlink()
        self.ask(refuse=True)

    def test_settled_and_held(self):
        self.peer.close()
        self.peer = probe.Service(probe.new_route())
        self.peer.provision()
        self.peer.activate()
        item = probe.item(self.peer.binding)
        self.peer.ok("source", "admit", item=item)
        delivery = item["event"]["delivery_id"]
        lease = self.peer.ok("worker", "acquire", delivery=delivery)["lease"]
        self.peer.ok("worker", "dispatch", lease=lease)
        self.peer.ok("destination", "effect", lease=lease)
        self.peer.ok("destination", "complete", lease=lease, proof=probe.receipt(item))
        conflict = probe.item(self.peer.binding)
        conflict["event"]["delivery_id"] = delivery
        self.peer.denied("source", "admit", item=conflict)
        self.peer.ok("operator", "backup")
        self.peer.ok("operator", "pause")
        status = self.peer.status()
        self.assertEqual((status["receipts"], status["held"]), (1, 1))
        self.plan["revision"] = self.peer.revision
        self.peer.stop()
        before = self.ask(apply=False)
        after = self.ask()
        for report in (before, after):
            self.assertEqual((report["receipts"], report["held"]), (1, 1))

    def test_unsupported_marker_schema(self):
        self.ask()
        probe.sql("ALTER TABLE "+TABLE+" ALTER COLUMN h1 DROP NOT NULL")
        self.ask(refuse=True, apply=False)
        self.ask(refuse=True)

    def test_offline_preflight_reads_the_actual_witness(self):
        cluster = int(probe.sql("SELECT system_identifier FROM pg_control_system()"))
        request = probe.encoded(self.peer.boot)+b"\n"
        original = Path("witness").read_bytes()
        for value in (cluster, cluster+1):
            completed = subprocess.run([probe.RUNNER, "preflight"],
                                       input=request+probe.encoded(value)+b"\n", timeout=5,
                                       capture_output=True, check=False)
            self.assertFalse(completed.stderr)
            if value == cluster:
                self.assertEqual(completed.returncode, 0)
                self.assertEqual(json.loads(completed.stdout), self.ask(apply=False))
            else:
                self.assertNotEqual(completed.returncode, 0)
                self.assertFalse(completed.stdout)
        self.assertEqual(original, Path("witness").read_bytes())

    def test_exact_commitment_identity(self):
        from hashlib import sha256
        row = self.ask(apply=False)
        ids = sorted(job["event"]["message_id"] for job in self.jobs)
        self.assertEqual(row.get("messages"), sha256(probe.encoded(ids)).hexdigest())
        self.assertEqual(row.get("reads"), sha256(probe.encoded([self.read_id])).hexdigest())
        self.assertEqual(row["messages"], self.ask()["messages"])
        self.assertNotIn(ids[0], str(row))

    def test_wrong_high_water(self):
        self.ask(refuse=True, revision=self.plan["revision"]-1)
        self.assertEqual(probe.sql("SELECT to_regclass('"+TABLE+"') IS NULL"), "t")


if __name__ == "__main__":
    probe.database()
    try:
        unittest.main(argv=["migration_check"])
    finally:
        probe.pg("stop")
