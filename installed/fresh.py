"""Read through the installed practice billing controller, validate at the release boundary."""
from base64 import b64decode
from copy import deepcopy
import json
import secrets
from uuid import UUID

from fixture import check
from observer import same_versions
from siteio import packet


class Fresh:
    injected = None
    def begin_review(self, visit):
        check(self.peer.role == "practice")
        encounter = self.encounters[visit]
        frame = self.endpoint.start(lambda: self.endpoint.post("review", {"encounter": encounter}))
        query = self.channel.unpack("read", packet(frame))
        check(query["encounter"] == encounter)
        return {"frame": frame, "request_id": str(UUID(hex=query["nonce"])),
                    "encounter_ref": self.ref("Encounter", encounter)}

    def read(self, frame, event, request_id):
        check(self.peer.role == "chart" and self.peer.authority(event))
        query = self.channel.unpack("read", packet(frame))
        nonce, encounter = query["nonce"], query["encounter"]
        check(str(UUID(hex=nonce)) == request_id)
        check(self.ref("Encounter", encounter) == event["encounter_ref"])
        encoded = self.endpoint.post("read", frame, integration=True)
        response = b64decode(encoded, validate=True)
        message = self.channel.unpack("response/"+nonce, response)
        self.channel.validate(message)
        check(message["message_type"] == "facts.result")
        payload = message["payload"]
        actual = [self.pointer(p) for p in self.wire.facts(payload, encounter)]
        change = event["change"]
        check(same_versions(change["targets"], actual))
        if change["type"] == "correction":
            previous = [self.pointer(d["supersedes"]) for d in payload["conditions"]]
            old = [p for p in change["previous"] if p["kind"] == "Condition"]
            check(same_versions(old, previous))
        self.reading = (encounter, self.fingerprint(payload), self.fingerprint(event), request_id)
        return {"request_id": request_id, "packet": response.hex()}

    def current(self, event, request_id):
        if not self.reading or not self.peer.authority(event):
            return False
        encounter, digest, identity, nonce = self.reading
        if nonce != request_id or self.fingerprint(event) != identity:
            return False
        import frappe
        frappe.db.rollback()
        try:
            signed = self.peer.module("ehr_site")._source(self.channel.scope, encounter)
            return signed is not None and self.fingerprint(signed.payload) == digest
        finally:
            frappe.db.rollback()

    def disturb(self, fault):
        # This is a disposable server configuration. Change a single source
        # input after the native response and before the release decision.
        check(self.peer.role == "chart")
        path = self.peer.path
        record = json.loads(path.read_text())
        if fault == "restore":
            self.reading = None
            if self.injected is None:
                return True
            if record["ehr_exchange"] != self.injected:
                return False
            record["ehr_exchange"] = self.peer.cfg
            self.injected = None
        else:
            cfg = deepcopy(self.peer.cfg)
            if fault == "key":
                cfg["transport_key"] = secrets.token_hex(32)
            elif fault == "link":
                cfg["links"][self.peer.uid]["billing_access"] = "revoked"
            elif fault == "verification":
                missing = path.absolute().with_name("missing-" + secrets.token_hex(16))
                check(not missing.exists() and not missing.is_symlink())
                cfg["current_record"] = str(missing)
            else:
                raise ValueError("unapproved fixture")
            check(self.injected is None and record["ehr_exchange"] == self.peer.cfg)
            self.injected = cfg
            record["ehr_exchange"] = cfg
        temporary = path.with_suffix(".pending")
        temporary.write_text(json.dumps(record))
        temporary.replace(path)
        return True

    def history(self, visit):
        import frappe
        encounter = self.encounters[visit]
        frappe.db.rollback()
        try:
            rows = frappe.db.sql("""SELECT ref,previous,retired,withdrawn,content
                FROM ehr_fact_history WHERE scope=%s AND encounter=%s""",
                (self.channel.scope, self.fingerprint(encounter)))
            expected = set()
            for kind, key in (("Encounter", encounter), ("Condition", encounter+"-DX")):
                prior = self.fingerprint((kind, key, 1))
                current = self.fingerprint((kind, key, 2))
                expected.update(((prior, None, 1, 0), (current, prior, 0, 0)))
            check(len(rows) == len(expected) == 4 and all(row[4] for row in rows))
            check({tuple(row[:4]) for row in rows} == expected)
            return {"retired": sum(bool(row[2]) for row in rows),
                        "current": sum(not row[2] for row in rows),
                        "predecessors": sum(bool(row[1]) for row in rows),
                        "digest": self.fingerprint(sorted(rows))}
        finally:
            frappe.db.rollback()

    def status(self, visit, revision):
        return self.endpoint.post("review_status", {"encounter": self.encounters[visit],
                                                        "revision": revision})
