"""Private installed historical authority for an exact, confirmed prior publication."""
from uuid import uuid4

import frappe

from fixture import check
from observer import same_versions, retired


READ_ONLY = "START TRANSACTION READ ONLY"


class Ended:
    permit = None

    def end_link(self):
        peer = self.peer
        event = str(uuid4())
        args = {"uid": peer.uid, "event": event, "reason": "peer_request"}
        check(self.endpoint.post("revoke", args) == event)
        frappe.db.rollback()
        try:
            check(self.channel.authorize() == "paused")
        finally:
            frappe.db.rollback()
        return True

    def enable_history(self):
        peer = self.peer
        link = peer.cfg["links"][peer.uid]
        link["historical_withdrawals"] = True
        peer.configure()
        check(self.channel.authorize() == "revoked")
        frappe.db.rollback()
        return True

    def withdraw(self, visit, permitted, wrong=False):
        check(self.peer.role == "chart")
        encounter = self.encounters[visit]
        points = [{"resource_type": "Encounter", "id": encounter, "version": 1},
                  {"resource_type": "Condition", "id": encounter+"-DX", "version": 2 if wrong else 1}]
        event = str(uuid4())
        fields = {"encounter": encounter, "event": event, "targets": points}
        mid = self.endpoint.post("withdraw", fields, denied=wrong or not permitted)
        return self.requested(mid, event, encounter) if mid else None

    def authorize_history(self, event, published):
        check(self.permit is None and published["change"]["type"] == "final")
        check(event["change"]["type"] == "withdrawal")
        check(event["encounter_ref"] == published["encounter_ref"])
        check(same_versions(published["change"]["targets"], event["change"]["targets"]))
        check(self.peer.authority(published, historical=True))
        if self.peer.role == "chart":
            verified = self.source(event["message_id"])
            check(all(event[key] == value for key, value in verified.items()))
        else:
            check(self.publication and self.publication[0] == published)
        self.permit = (event, published)
        return self.prior(event)

    def prior(self, event):
        if not self.permit or self.permit[0] != event or not self.peer.authority(event, historical=True):
            return False
        published = self.permit[1]
        frappe.db.rollback()
        try:
            frappe.db.sql(READ_ONLY)
            if self.peer.role == "chart":
                return self.chart_accepted(frappe.db.sql, published)
            original, bound, signed, stamp = self.publication
            return (original == published and bool(stamp)
                    and self.receipt(frappe.db.sql, bound, signed, published["change"], True) == stamp)
        finally:
            frappe.db.rollback()

    def chart_accepted(self, sql, event):
        rows = sql("""SELECT status FROM ehr_outbox
            WHERE pair=%s AND scope=%s AND source_event=%s AND message_id=%s
            AND envelope IS NULL AND accepted IS NOT NULL""",
            (self.peer.gate.pair_id(self.peer.cfg), self.channel.scope,
             event["source_event_id"], event["message_id"]))
        return rows == (("accepted",),)

    def submitted(self, revision):
        # Ask the real practice's advisory policy about this saved review.
        # Never create a claim or mark any case as submitted.
        api = self.peer.module("ehr_site")
        reader = api.Receiver(self.channel, api.SiteLedger(),
                              authorize_review=lambda scope: scope == self.channel.scope)
        try:
            return reader.review_action(revision, submitted=True)
        finally:
            frappe.db.rollback()

    def preservation(self):
        check(self.peer.role == "practice")
        frappe.db.rollback()
        try:
            frappe.db.sql(READ_ONLY)
            def digest(table):
                values = frappe.db.sql("SELECT * FROM " + table)
                return self.fingerprint(sorted(repr(row) for row in values))
            return {"evidence": digest("ehr_evidence"),
                        "cases": digest("`tabOpenPractice Billing Case`"),
                        "claims": digest("`tabOpenPractice Claim Batch`")}
        finally:
            frappe.db.rollback()

    def withdrawn(self, visit):
        encounter = self.encounters[visit]
        expected = {self.fingerprint((kind, key, 1))
                    for kind, key in (("Encounter", encounter), ("Condition", encounter+"-DX"))}
        frappe.db.rollback()
        try:
            frappe.db.sql(READ_ONLY)
            rows = frappe.db.sql("""SELECT ref,retired,withdrawn FROM ehr_fact_history
                                WHERE scope=%s AND encounter=%s""",
                                (self.channel.scope, self.fingerprint(encounter)))
            check(retired(expected, rows))
            return {"count": len(rows), "digest": self.fingerprint(sorted(rows))}
        finally:
            frappe.db.rollback()
