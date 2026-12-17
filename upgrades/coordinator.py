"""Operator gate for one exclusive transition in a private target."""
import hmac
import os
import time

import compatibility
import migration
import progress
import install
from install import exclusive
import seal
from seal import require
import service


def transfer_key(original, plan):
    return hmac.digest(original, b"openHealthHub/transition/v1\0"+seal.encode(plan), "sha256")


def readiness(plan, reports, now):
    compatibility.recovery(plan["baseline"], now)
    compatibility.compare(reports, plan["to"])


def baseline_match(plan, before):
    require(before["migrated"] is False, "before")
    for key in ("generation", "decisions", "revision", "expires", "jobs", "checkpoint"):
        require(seal.encode(before[key]) == seal.encode(plan["baseline"][key]), "continuity")


def continuity(plan, before, after):
    baseline_match(plan, before)
    compatibility.compare(after, before | {"migrated": True})


def observed(plan, actual, reports, now):
    compatibility.recovery(plan["baseline"], now)
    compatibility.compare(reports, plan["from"])
    compatibility.compare(actual, {k: plan["baseline"][k]
                                   for k in ("owner", "cluster", "checkpoint", "witness")})


def components(meta, target, generation, binary, migrated):
    report = compatibility.inventory(meta, target, generation, migrated)
    require(seal.digest_of(binary) == report["service"], install.RELEASE)
    return report


def rebind(previous, key, marker):
    phase, resources = previous.decode(marker)
    require(phase == install.INSTALLED and previous.key != key, install.OCCUPIED)
    return install.Ownership(key).encode(phase, resources | {"previous": seal.digest_of(marker)})


PROOF = "evidence"
BEFORE = "before"
AFTER = "after"
BASE = "baseline"
CANDIDATE = "to"
STAMP = "owner"


def now():
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME)//1_000_000


def observed_store():
    state = install.private_store()
    require("checkpoint" in state, PROOF)
    marker = install.regular(install.HOME/install.RECORD)
    return {STAMP: seal.digest_of(marker), "cluster": seal.digest_of(install.database_identity()["cluster"].encode()),
            "witness": state["witness"], "checkpoint": state["checkpoint"]}


class Transition:
    def __init__(self, plan, meta, delta, files, selection, legacy_key):
        origin = plan["from"]
        self.target = origin["target"]
        baseline = plan[BASE]
        expected = compatibility.plan(meta, origin, self.target, baseline, plan["identity"],
                                      baseline["expires"]-1)
        compatibility.compare(plan, expected)
        self.plan = plan
        self.meta = meta
        self.prior = files
        self.delta = delta
        self.files = files | {seal.BINARY: delta[seal.BINARY]}
        self.selection = selection
        self.old = install.Ownership(legacy_key)
        self.owner = install.Ownership(transfer_key(legacy_key, plan))
        self.directory = service.ROOT/"transition"
        self.log = progress.Progress(self.directory, self.owner.key, plan)

    def installed(self, upgraded):
        return self.files if upgraded else self.prior

    def check(self, upgraded):
        contents = self.installed(upgraded)
        require(self.owner.inspect(contents) == install.INSTALLED, PROOF)
        measurement = observed_store()
        for name in ("cluster", "witness", "checkpoint"):
            require(self.plan[BASE][name] == measurement[name], PROOF)
        return measurement

    def preflight(self, reports):
        require(self.old.inspect(self.prior) == install.INSTALLED, PROOF)
        measured = observed_store()
        observed(self.plan, measured, reports, now())
        return measured

    def measure(self):
        marker = install.regular(install.HOME/install.RECORD)
        if seal.digest_of(marker) == self.plan[BASE][STAMP]:
            measured = self.preflight(self.plan["from"])
            upgraded = False
        else:
            binary = install.regular(install.HOME/install.RELEASE/seal.BINARY, seal.LIMIT)
            upgraded = binary == self.delta[seal.BINARY]
            measured = self.check(upgraded)
        return seal.digest_of(seal.encode([measured, upgraded]))

    def claim(self):
        initial = self.preflight(self.plan["from"])
        marker = install.regular(install.HOME/install.RECORD)
        require(initial[STAMP] == seal.digest_of(marker), PROOF)
        progress.persist(install.HOME/install.PENDING, rebind(self.old, self.owner.key, marker))
        self.owner.commit()
        self.check(False)

    def inspect(self, apply):
        return migration.execute(self.owner, self.selection, self.delta[seal.BINARY],
                                 self.plan, apply)

    def switch(self, forward):
        self.check(not forward)
        migration.switch(install.HOME/install.RELEASE/seal.BINARY,
                         self.installed(not forward)[seal.BINARY],
                         self.installed(forward)[seal.BINARY])
        self.check(forward)

    def verify(self, data):
        require(BEFORE in data and AFTER in data, PROOF)
        continuity(self.plan, data[BEFORE], data[AFTER])
        self.check(True)
        report = self.inspect(False)
        continuity(self.plan, data[BEFORE], report)
        return data | {"verified": True}

    def apply(self, action, data):
        if action == "prepare":
            self.claim()
        elif action == "drain":
            self.check(False)
            report = self.inspect(False)
            require(report["migrated"] is False, PROOF)
            return {BEFORE: report}
        elif action == "checkpoint":
            require(BEFORE in data, PROOF)
            self.check(False)
            baseline_match(self.plan, data[BEFORE])
            compatibility.compare(self.inspect(False), data[BEFORE])
            return data | {"sealed": True}
        elif action == "migrate":
            require(data.get("sealed") is True and BEFORE in data, PROOF)
            self.check(False)
            result = self.inspect(True)
            continuity(self.plan, data[BEFORE], result)
            return data | {AFTER: result}
        elif action == "activate":
            require(BEFORE in data and AFTER in data, PROOF)
            continuity(self.plan, data[BEFORE], data[AFTER])
            self.switch(True)
        elif action == "verify":
            return self.verify(data)
        elif action == "handback":
            require(data.get("verified") is True, PROOF)
            self.check(True)
        else:
            raise seal.Refusal(PROOF)
        return data

    def drive(self, action, reports):
        require(action in ("plan", "advance"), PROOF)
        compatibility.recovery(self.plan[BASE], now())
        if action == "plan":
            self.preflight(reports)
            return self.plan
        if not os.path.lexists(self.directory):
            self.preflight(reports)
            self.directory.mkdir(mode=0o700)
            install.sync(service.ROOT)
        count, _, _ = self.log.current()
        after_activation = count >= 3*progress.STEPS.index("activate")+2
        compatibility.compare(reports, self.plan[CANDIDATE if after_activation else "from"])
        return self.log.advance(self.measure, self.apply)

    def health(self, reports):
        require(not os.path.lexists(service.ROOT/"return-intent"), PROOF)
        require(self.directory.is_dir() and not os.path.lexists(service.ROOT/"activated"), PROOF)
        verified = self.log.complete(self.measure)
        require(verified.get("verified") is True, PROOF)
        self.check(True)
        readiness(self.plan, reports, now())
        return {"health": "ready"}

    def start(self, reports):
        require(not os.path.lexists(service.ROOT/"return-intent"), PROOF)
        readiness(self.plan, reports, now())
        require(self.directory.is_dir(), PROOF)
        count, entry, stamp = self.log.current()
        require(count == len(self.log.boundaries) and entry["data"].get("verified") is True, PROOF)
        receipt = hmac.digest(self.owner.key, b"activated/v1\0"+stamp.encode(), "sha256")
        marker = service.ROOT/"activated"
        if os.path.lexists(marker):
            require(hmac.compare_digest(install.regular(marker), receipt), PROOF)
        else:
            self.health(reports)
            progress.persist(marker, receipt)
        # dispatch authenticates the latest stopped inventory and the original files.
        install.dispatch("start", self.owner, self.selection, self.files)
