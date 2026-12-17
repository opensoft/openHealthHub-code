"""Operator gate for one exclusive transition in a private target."""
import hmac

import compatibility
from install import exclusive
import seal
from seal import require
import service


def transfer_key(original, plan):
    return hmac.digest(original, b"openHealthHub/transition/v1\0"+seal.encode(plan), "sha256")


def readiness(plan, reports, now):
    compatibility.recovery(plan["baseline"], now)
    compatibility.compare(reports, plan["to"])


def continuity(plan, before, after):
    require(before["migrated"] is False, "before")
    for key in ("generation", "decisions", "revision", "expires", "jobs", "checkpoint"):
        require(seal.encode(before[key]) == seal.encode(plan["baseline"][key]), "continuity")
    compatibility.compare(after, before | {"migrated": True})
