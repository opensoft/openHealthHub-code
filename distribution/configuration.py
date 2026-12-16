"""Closed offline configuration and separately provisioned reference store."""
from dataclasses import dataclass
import hmac
import json
import re

import seal
from seal import require

ID = r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"
IDS = ("tenant_id", "source_id", "destination_id", "route_id", "link_id")
ROLES = ("editor", "source", "destination", "approver", "operator", "worker",
         "auditor", "direct", "pause", "master")
POLICY = {"version": 1, "database": "private-postgres-15", "listener": "private-pipe",
          "limits": {"seconds": 240, "decisions": 64, "destroy_hours": 24,
                     "export_days": 30, "memory_mib": 768, "processes": 256}}
PROFILE = dict(seal.CONTRACTS, purpose="billing", profile="openchart-billing-v1")
INVALID = "configuration"
REFERENCE = "reference"
IDENTITY = "identity"
INPUT_MAX = 16384


def unique(pairs):
    row = dict(pairs)
    require(len(row) == len(pairs), INVALID)
    return row


def unsupported(_):
    raise seal.Refusal(INVALID)


def parse(data):
    require(isinstance(data, bytes) and 0 < len(data) <= INPUT_MAX, INVALID)
    try:
        result = json.loads(data.decode("ascii"), object_pairs_hook=unique,
                            parse_constant=unsupported, parse_float=unsupported)
    except (RecursionError, ValueError):
        raise seal.Refusal(INVALID) from None
    require(isinstance(result, dict), INVALID)
    return result


def exact(row, keys):
    require(isinstance(row, dict) and row.keys() == set(keys), INVALID)


def scope(binding):
    exact(binding, (*IDS, *PROFILE))
    seen = set()
    for key in IDS:
        value = binding[key]
        require(isinstance(value, str) and re.fullmatch(ID, value), "scope")
        seen.add(value)
    require(len(seen) == len(IDS) and all(binding[k] == v for k, v in PROFILE.items()), "scope")
    return seen


def references(names, keys, seen):
    exact(names, ROLES)
    result = {}
    for role, ref in names.items():
        require(isinstance(ref, str) and re.fullmatch(role + "/" + ID, ref), REFERENCE)
        identifier = ref.split("/")[1]
        require(identifier not in seen, REFERENCE)
        seen.add(identifier)
    exact(keys, names.values())
    for role, ref in names.items():
        value = seal.material(keys[ref], 32, REFERENCE)
        require(any(value) and value not in result.values(), REFERENCE)
        result[role] = value
    return result


@dataclass(frozen=True, repr=False)
class Selection:
    boot: dict
    owner: bytes
    release: str
    plan: str

    def report(self):
        return {"version": seal.VERSION, "schema": 1, "state": "planned", "purpose": "billing",
                "release": self.release, "plan": self.plan}


def resolve(data, provisioned, target, release):
    plan, trust = parse(data), parse(provisioned)
    exact(plan, (*POLICY, "target", "binding", "roles"))
    exact(trust, ("target", "release", "plan", "keys"))
    require(all(seal.encode(plan[k]) == seal.encode(v) for k, v in POLICY.items()), INVALID)
    require(any(seal.material(target, 32, IDENTITY)) and
            target == plan["target"] == trust["target"], IDENTITY)
    require(any(seal.material(release, 32, IDENTITY)) and
            release == trust["release"] and seal.digest_of(data) == trust["plan"], IDENTITY)
    values = references(plan["roles"], trust["keys"], scope(plan["binding"]))
    master = values.pop("master")
    binding = seal.encode(["ownership-v1", trust])
    owner = hmac.digest(master, binding, "sha256")
    boot = {"binding": plan["binding"], "secret": list(master),
            "principals": {role: list(value) for role, value in values.items()}}
    return Selection(boot, owner, release, trust["plan"])
