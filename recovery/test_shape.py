"""All privileged operations reject unrecognized arguments."""
import unittest
from probe import Service, new_route


class ClosedShape(unittest.TestCase):
    def test_no_parameter_smuggling(self):
        peer = Service(new_route())
        self.addCleanup(peer.close)
        peer.provision()
        for role, operation in (("editor", "draft"), ("auditor", "status"),
                                ("operator", "pause"), ("source", "revoke")):
            with self.subTest(operation=operation):
                peer.denied(role, operation, override=True)
        self.assertEqual(peer.revision, 0)
        peer.activate()

    def test_resolution_cannot_settle_an_unsent_first_attempt(self):
        from probe import item, receipt
        peer = Service(new_route())
        self.addCleanup(peer.close)
        peer.provision()
        peer.activate()
        task = item(peer.binding)
        peer.ok("source", "admit", item=task)
        lease = peer.ok("worker", "acquire", delivery=task["event"]["delivery_id"])["lease"]
        proof = receipt(task)
        peer.denied("destination", "resolve", lease=lease, proof=proof)
        self.assertEqual(peer.status()["receipts"], 0)
        peer.ok("worker", "dispatch", lease=lease)
        peer.ok("destination", "resolve", lease=lease, proof=proof)

    def test_private_cluster_paths(self):
        import os
        from pathlib import Path
        import stat
        from probe import sql
        peer = Service(new_route())
        self.addCleanup(peer.close)
        peer.provision()
        root = Path(__file__).resolve().parent
        for setting in ("data_directory", "unix_socket_directories"):
            location = Path(sql("SHOW "+setting))
            with self.subTest(setting=setting):
                self.assertEqual(location.resolve().parent, root)
                self.assertEqual(location, location.resolve())
                self.assertEqual(location.owner(), root.owner())
                self.assertEqual(stat.S_IMODE(location.stat().st_mode), 0o700)
        self.assertEqual(root.stat().st_uid, os.geteuid())
        self.assertEqual(stat.S_IMODE(root.stat().st_mode), 0o700)
        self.assertEqual(Path.cwd().parent, root)

    def test_canonical_identity(self):
        from copy import deepcopy
        from probe import item, receipt
        peer = Service(new_route())
        self.addCleanup(peer.close)
        peer.provision()
        peer.activate()
        original = item(peer.binding)
        event = original["event"]
        message, target, extra = (deepcopy(original) for _ in range(3))
        message["event"]["message_id"] = event["message_id"].replace("-", "")
        target["event"]["change"]["targets"][0]["ref"] = event["encounter_ref"].replace("-", "")
        extra["event"]["unknown"] = True
        for candidate in (message, target, extra):
            with self.subTest(op="admit"):
                peer.denied("source", "admit", item=candidate)
                self.assertEqual(peer.status()["jobs"], 0)
        if peer.status()["jobs"] == 0:
            peer.ok("source", "admit", item=original)
        lease = peer.ok("worker", "acquire", delivery=event["delivery_id"])["lease"]
        peer.ok("worker", "dispatch", lease=lease)
        proof = receipt(original)
        peer.ok("destination", "complete", lease=lease, proof=proof)
        peer.ok("operator", "pause")
        for candidate in (message, target, extra):
            with self.subTest(op="compare"):
                peer.denied("operator", "compare", intents=[candidate], receipts=[proof], held=[], consumed=[])
                peer.denied("approver", "resume")
        peer.ok("operator", "compare", intents=[original], receipts=[proof], held=[], consumed=[])
        peer.ok("approver", "resume")

    def test_queued_successor_waits_without_losing_eligibility(self):
        from probe import item, receipt
        peer = Service(new_route())
        self.addCleanup(peer.close)
        peer.provision()
        peer.activate()
        first = item(peer.binding)
        second = item(peer.binding)
        before = first["event"]
        second["sequence"] = 2
        previous = before["change"]["targets"]
        change = {"type": "correction", "previous": previous, "targets": [dict(previous[0], version=2)]}
        second["event"].update(encounter_ref=before["encounter_ref"], change=change)
        key = second["event"]["delivery_id"]
        for task in (first, second):
            peer.ok("source", "admit", item=task)
        peer.denied("worker", "acquire", delivery=key)
        lease = peer.ok("worker", "acquire", delivery=before["delivery_id"])["lease"]
        peer.ok("worker", "dispatch", lease=lease)
        peer.ok("destination", "complete", lease=lease, proof=receipt(first))
        peer.restart()
        self.assertEqual(peer.ok("worker", "acquire", delivery=key)["lease"]["attempt"], 1)
        self.assertEqual(peer.status()["held"], 0)
