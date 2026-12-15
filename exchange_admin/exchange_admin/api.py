"""Only the trusted per-request broker can bind a login to its specific mTLS service."""
import re
from uuid import UUID

import frappe

REVIEW = {"state", "digest", "source", "destination", "revision"}
FIELDS = {"time", "run", "role", "revision", "operation", "outcome", "counts"}
ROLES = {"editor", "approver", "source", "destination", "operator", "auditor", "worker",
         "unknown", "recovery"}
ACTIONS = {"draft", "review", "publish", "resume", "pause", "retry", "audit"}
OPERATIONS = ACTIONS | {"grant", "revoke", "restore", "exchange", "invalid"}


def number(value):
    return type(value) is int and 0 <= value < 2**64


def fingerprint(value):
    return type(value) is str and re.fullmatch("[0-9a-f]{64}", value) is not None


def redacted(row):
    return (type(row) is dict and set(row) == FIELDS and row["run"] == "local"
            and row["role"] in ROLES and row["operation"] in OPERATIONS
            and row["outcome"] in ("allowed", "denied")
            and all(number(row[k]) for k in ("time", "revision", "counts")))


def project(operation, result, revision, digest):
    if operation == "audit":
        if type(result) is list and len(result) <= 64 and all(map(redacted, result)):
            return result
    elif operation == "retry":
        if result is None:
            return {"outcome": "allowed"}
    elif (type(result) is dict and set(result) == REVIEW and number(result["revision"])
          and result["state"] in ("disabled", "draft", "active", "paused")
          and (fingerprint(result["digest"]) or result["digest"] == "")
          and all(type(result[k]) is bool for k in ("source", "destination"))):
        state = result["state"]
        if (state == "disabled") != (result["digest"] == ""):
            return None
        if state == "active" and not (result["source"] and result["destination"]):
            return None
        if operation in ("publish", "resume") and (state != "active" or digest != result["digest"]):
            return None
        if operation == "draft" and (state != "draft" or result["source"] or result["destination"]):
            return None
        if operation == "pause" and state != "paused":
            return None
        if revision is not None and revision + 1 != result["revision"]:
            return None
        return result
    return None


@frappe.whitelist(methods=["POST"])
def submit(operation, revision=None, digest=None, delivery_id=None):
    """Return no details on missing authority, refused operations or service errors."""
    try:
        user = frappe.session.user
        if getattr(frappe, "request", None) is not None:
            from .session import channel
            fields = {"operation": operation, "revision": revision, "digest": digest, "delivery_id": delivery_id}
            broker = channel(frappe, {k: v for k, v in fields.items() if v is not None})
        else:
            broker = getattr(frappe.local, "exchange_control", None)
        if not user or user == "Guest" or broker is None or broker.user != user or operation not in ACTIONS:
            return None
        args = {"operation": operation}
        if operation in ("review", "audit", "pause"):
            if revision is not None:
                return None
        else:
            if not number(revision):
                return None
            args["revision"] = revision
        if operation in ("publish", "resume"):
            if not fingerprint(digest):
                return None
            args["digest"] = digest
        elif digest is not None:
            return None
        if operation == "retry":
            if str(UUID(delivery_id)) != delivery_id:
                return None
            args["delivery_id"] = delivery_id
        elif delivery_id is not None:
            return None
        status, result = broker.send(**args)
        return project(operation, result, revision, digest) if status == 200 else None
    except Exception:
        # A framework traceback must never contain a broker request or credential.
        return None
