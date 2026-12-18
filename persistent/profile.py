"""Verify a synthetic control inventory. Never execute a supplied member."""
from dataclasses import dataclass
import json
import re
import subprocess

from distribution import seal
from persistent.custody import Authority, PROFILE, token, valid_key

DOMAIN = b"openHealthHub/persistent/profile/v1\0"
PINS = {"Cargo.lock": seal.LOCK, "openchart-mapping.json": seal.CONTRACTS["mapping_pin"],
        "upstreams.lock.json": seal.INPUTS["upstreams"]}
MEMBERS = frozenset((*PINS, "profile.py", "custody.py", "operator.md", "seal.py"))
SERVICES = frozenset(("hub", "administration", "chart", "practice", "direct-chart",
                      "direct-practice", "issuer", "vault", "witness", "pause", "observer"))
RESOURCE_FIELDS = frozenset(("identity", "store", "namespace", "trust"))
TARGET = {
    "profile": PROFILE, "origin": "synthetic", "platform": "linux/amd64",
    "network": "loopback-only", "storage": "private-tmpfs", "published": False,
    "host_mounts": False, "watchdog": True, "postgres": 15,
}
LIMITS = {"seconds": 240, "decisions": 64, "destroy_hours": 24, "export_days": 30}


@dataclass(frozen=True, repr=False)
class Approval:
    """External inputs supplied independently of the untrusted inventory."""
    signer: bytes
    digest: str
    guide: str


@dataclass(frozen=True)
class Disabled:
    digest: str

    def report(self):
        return {"profile": PROFILE, "state": "disabled", "admissions": 0, "digest": self.digest}


def inventory(source, members):
    """Rebuild the sole admissible manifest from the exact candidate bytes."""
    seal.require(type(source) is str and re.fullmatch("[0-9a-f]{40}", source)
                 and source != "0"*40, "profile")
    seal.require(type(members) is dict and members.keys() == MEMBERS, "profile")
    hashes = {}
    for name, data in members.items():
        seal.require(type(data) is bytes and 0 < len(data) <= 1024*1024, "profile")
        hashes[name] = seal.digest_of(data)
    seal.require(all(hashes[k] == pin for k, pin in PINS.items()), "profile")
    return seal.encode({
        **TARGET, "source": source, "limits": LIMITS, "members": hashes,
        "runtime": seal.RUNTIME, "builder": seal.BUILDER, "dependencies": seal.INPUTS,
        "contracts": dict(seal.CONTRACTS, profile="openchart-billing-v1",
                          facts="2.0", link="1.0", purpose="billing"),
    })


def verified(manifest, signature, members, approval):
    try:
        seal.require(type(approval) is Approval and valid_key(approval.signer), "profile")
        seal.require(type(manifest) is bytes and 0 < len(manifest) <= 16384, "profile")
        seal.require(type(signature) is bytes and len(signature) == 64, "profile")
        seal.require(seal.digest_of(manifest) == approval.digest, "profile")
        seal.require(seal.authentic(approval.signer, signature, DOMAIN + manifest), "profile")
        candidate = json.loads(manifest.decode("ascii"))
        seal.require(type(candidate) is dict, "profile")
        seal.require(inventory(candidate.get("source"), members) == manifest, "profile")
        seal.require(seal.digest_of(members["operator.md"]) == approval.guide, "profile")
    except (ValueError, TypeError, RuntimeError, OSError, subprocess.SubprocessError):
        raise ValueError("profile") from None


def snapshot(observe):
    """Consume independent observations only. Never read target claims from the release."""
    try:
        row = observe()
        seal.require(type(row) is dict and row.keys() == TARGET.keys() | {"services"}, "target")
        for key, value in TARGET.items():
            seal.require(type(row[key]) is type(value) and row[key] == value, "target")
        services = row["services"]
        seal.require(type(services) is dict and services.keys() == SERVICES, "target")
        seen = set()
        for resources in services.values():
            seal.require(type(resources) is dict and resources.keys() == RESOURCE_FIELDS, "target")
            for item in resources.values():
                seal.require(token(item) and item not in seen, "target")
                seen.add(item)
        return seal.digest_of(seal.encode(row))
    except (ValueError, TypeError, LookupError, RuntimeError, OSError, StopIteration,
            subprocess.SubprocessError):
        raise ValueError("target") from None


def start(*, manifest, signature, members, approval, observe, authority, installer):
    """An inert identity report only. No package writes, installation or publication."""
    verified(manifest, signature, members, approval)
    target = snapshot(observe)
    seal.require(type(authority) is Authority and authority.scope == approval.digest
                 and authority.release == approval.signer, "authority")
    authority.require("install", target, installer)
    seal.require(snapshot(observe) == target, "target")
    verified(manifest, signature, members, approval)
    return Disabled(approval.digest)
