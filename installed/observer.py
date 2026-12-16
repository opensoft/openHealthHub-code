"""Site-local correlation. Keep the clinical payload and native keys out of Rust."""
from datetime import datetime
from hashlib import sha256
import hmac
import json
from uuid import UUID


def opaque(key, kind, value):
    names = json.dumps(["installed-reference-v1", kind, value], separators=(",", ":")).encode()
    digest = hmac.digest(bytes.fromhex(key), names, sha256)
    return str(UUID(bytes=digest[:16], version=4))


def settled(outcome):
    if not isinstance(outcome, dict):
        return False
    if outcome == {"action": "read_final_facts"}:
        return True
    count = outcome.get("count")
    if type(count) is not int or count < 1:
        return False
    if outcome == {"action": "read_corrected_facts", "count": count}:
        return True
    return (outcome.get("reconcile") is False and
            outcome == {"action": "review_withdrawal", "reason": "withdrawn",
                        "count": count, "reconcile": False})


def confirmed(bound, outcome, rows, *, pending, expired, staged, exact):
    if (pending is not False or expired is not False or staged is not False
            or exact is not True or len(rows) != 1 or not settled(outcome)):
        return False
    row = rows[0]
    if len(row) != 5 or tuple(row[:3]) != bound or row[3] != outcome or not settled(row[3]):
        return False
    try:
        return datetime.fromisoformat(row[4]).utcoffset() is not None
    except (TypeError, ValueError):
        return False


def same_versions(expected, actual):
    def versions(points):
        return {(p["kind"], p["ref"]): p["version"] for p in points}

    wanted = versions(expected)
    return (0 < len(wanted) == len(expected) == len(actual)
            and all(type(row["version"]) is int for row in actual)
            and wanted == versions(actual))


def first_attempt(expected, rows, now):
    # Includes earlier attempts due within the bounded dispatch window.
    if not rows:
        return False
    mid, status, attempts, due = rows[0]
    return mid == expected and status == "ready" and attempts == 0 and due <= now
