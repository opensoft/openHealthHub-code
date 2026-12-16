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


def settled(outcome, change):
    if not isinstance(outcome, dict):
        return False
    if change is None or change.get("type") == "final":
        return outcome == {"action": "read_final_facts"}
    count = outcome.get("count")
    if type(count) is not int or count < 1:
        return False
    if change.get("type") == "correction":
        return (outcome == {"action": "read_corrected_facts", "count": count}
                and count == len(change["previous"]) == len(change["targets"]))
    return (change.get("type") == "withdrawal" and count == len(change["targets"])
            and outcome.get("reconcile") is False and
            outcome == {"action": "review_withdrawal", "reason": "withdrawn",
                        "count": count, "reconcile": False})


def confirmed(bound, outcome, rows, *, pending, expired, staged, exact, change=None):
    if (pending is not False or expired is not False or staged is not False
            or exact is not True or len(rows) != 1 or not settled(outcome, change)):
        return False
    row = rows[0]
    if len(row) != 5 or tuple(row[:3]) != bound or row[3] != outcome or not settled(row[3], change):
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


def effects(before, after):
    delta = {"accepted": 1, "receipts": 1, "outbound": -1,
             "billing": 0, "batches": 0, "events": 0, "deliveries": 0,
             "encounters": 0, "evidence": 0}
    return (before.keys() == after.keys() == delta.keys()
            and all(type(value) is int and value >= 0
                    for row in (before, after) for value in row.values())
            and all(after[k] == before[k] + v for k, v in delta.items()))


def read_only(before, after):
    if not before or not before.issubset(after) or len(after) != len(before) + 1:
        return False
    row, = after - before
    return len(row) == 3 and row[:2] == ("witness", "consumed")


def retired(expected, rows):
    return (len(expected) == len(rows) == 2 and {row[0] for row in rows} == expected
            and all(a == b == 1 for _, a, b in rows))


def preserved(before, after):
    return bool(before) and before == after
