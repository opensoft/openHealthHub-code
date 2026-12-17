"""Pure comparison against the reviewed combination. No target or network access."""
import release_pair
import seal
from seal import require

RECOVERY = "recovery"
SCOPE = "scope"
UPGRADE = "exchange_upgrade_v1"
VERSION = "generation"
FIELDS = {"witness", "checkpoint", "cluster", "owner", "expires", "decisions",
          "revision", VERSION, "paused", "jobs", "paths"}


def inventory(meta, target, generation, upgraded):
    release_pair.validate(meta)
    require(type(generation) is int and 0 < generation < 2**63, VERSION)
    require(any(seal.material(target, 32, SCOPE)), SCOPE)
    binary = meta["sha256"][seal.BINARY] if upgraded else release_pair.OLD_BINARY
    return {"target": target, VERSION: generation, "service": binary,
            "database": ["15.20", 1, int(upgraded)], "administration": ["0.1.0", "15.128.0"],
            "configuration": 1, "contracts": dict(seal.CONTRACTS),
            "participant": release_pair.MANIFEST, "adapters": release_pair.MANIFEST,
            "peers": dict(seal.INPUTS)}


def returns(row):
    if row["held"] or row["queued"] or row["revoked"] or row["uncertain"] > 1:
        return ["hold"]
    return ["coordinated" if row["uncertain"] else "compatible", "hold"]


def recovery(evidence, now):
    require(isinstance(evidence, dict) and evidence.keys() == FIELDS, RECOVERY)
    tokens = [evidence[k] for k in ("witness", "checkpoint", "cluster", "owner")]
    for token in tokens:
        require(any(seal.material(token, 32, RECOVERY)), RECOVERY)
    require(len(set(tokens)) == len(tokens), RECOVERY)
    for field in ("expires", "decisions", "revision", VERSION, "jobs"):
        require(type(evidence[field]) is int and evidence[field] > 0, RECOVERY)
    require(evidence["paused"] is True and type(now) is int and now >= 0, RECOVERY)
    require(evidence["paths"] in (["compatible", "hold"], ["coordinated", "hold"], ["hold"]),
            RECOVERY)
    require(now < evidence["expires"] <= now+240000 and
            evidence["revision"] == evidence["decisions"] < 60, RECOVERY)


def compare(actual, expected):
    require(isinstance(actual, dict) and actual.keys() == expected.keys(), SCOPE)
    for name, value in expected.items():
        require(seal.encode(value) == seal.encode(actual[name]), name)


def plan(meta, actual, target, baseline, identity, now, approval):
    release_pair.validate_approval(approval)
    recovery(baseline, now)
    require(any(seal.material(identity, 32, SCOPE)) and identity != target, SCOPE)
    generation = baseline[VERSION]
    require(generation == 1, VERSION)
    before = inventory(meta, target, generation, False)
    compare(actual, before)
    return {"identity": identity, "approval": approval.copy(), "manifest": seal.digest_of(seal.encode(meta)),
            "migration": UPGRADE, "baseline": dict(baseline), "from": before,
            "to": inventory(meta, target, generation+1, True),
            "return": list(baseline["paths"])}
