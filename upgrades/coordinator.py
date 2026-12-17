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
import session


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
FAILED = "failed-probe"


def now():
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME)//1_000_000


def observed_store():
    state = install.private_store()
    require("checkpoint" in state, PROOF)
    marker = install.regular(install.HOME/install.RECORD)
    return {STAMP: seal.digest_of(marker), "cluster": seal.digest_of(install.database_identity()["cluster"].encode()),
            "witness": state["witness"], "checkpoint": state["checkpoint"]}


def expected_report(plan, count):
    if count >= 3*progress.STEPS.index("activate")+2:
        return plan[CANDIDATE]
    if count >= 3*progress.STEPS.index("migrate")+2:
        return plan["from"] | {"database": plan[CANDIDATE]["database"]}
    return plan["from"]


class Transition:
    def __init__(self, plan, meta, delta, files, selection, legacy_key):
        origin = plan["from"]
        self.target = origin["target"]
        baseline = plan[BASE]
        expected = compatibility.plan(meta, origin, self.target, baseline, plan["identity"],
                                      baseline["expires"]-1, plan["approval"])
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
        compatibility.compare(reports, self.plan["from"])
        require(self.old.inspect(self.prior) == install.INSTALLED, PROOF)
        measured = observed_store()
        observed(self.plan, measured, reports, now())
        snapshot = migration.offline(self.selection, self.delta[seal.BINARY])
        baseline_match(self.plan, snapshot)
        require(compatibility.returns(snapshot) == self.plan["return"], PROOF)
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
        initial = self.plan[BASE]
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
        binary = install.regular(install.HOME/install.RELEASE/seal.BINARY, seal.LIMIT)
        components(self.meta, self.target, self.plan[CANDIDATE]["generation"], binary, True)
        report = migration.execute(self.owner, self.selection, self.delta[seal.BINARY], self.plan,
                                   False, probe=True)
        continuity(self.plan, data[BEFORE], report)
        return data | {"verified": True, "ready": True}

    def apply(self, action, data):
        if action == "prepare":
            self.check(False)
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
            require(data.get("verified") is True and data.get("ready") is True, PROOF)
            self.check(True)
        else:
            raise seal.Refusal(PROOF)
        return data

    def reclaim(self, reports):
        compatibility.compare(reports, self.plan["from"])
        marker = install.regular(install.HOME/install.RECORD)
        pending = install.HOME/install.PENDING
        original = self.plan[BASE][STAMP]
        if not os.path.lexists(pending) and seal.digest_of(marker) == original:
            self.preflight(reports)
            self.claim()
            return
        # A staged, plan-authenticated owner is already a fence for the original installer.
        staged = os.path.lexists(pending)
        data = install.regular(pending) if staged else marker
        phase, resources = self.owner.decode(data)
        require(phase == install.INSTALLED and resources.pop("previous", None) == original, PROOF)
        require(resources == self.owner.resources(phase), PROOF)
        if staged:
            require(seal.digest_of(marker) == original and
                    data == rebind(self.old, self.owner.key, marker), PROOF)
            install.intact(self.prior)
            install.owned(install.HOME, {install.RECORD, install.PENDING, install.RELEASE,
                                        *install.RESOURCE})
            install.private_store()
            self.owner.commit()
        self.check(False)

    def reserve(self, reports):
        self.reclaim(reports)
        self.directory.mkdir(mode=0o700)
        install.sync(service.ROOT)

    def reconcile(self, action, data):
        # Never retry a write following loss of its reply.
        if action == "migrate":
            require(data.get("sealed") is True and BEFORE in data, PROOF)
            self.check(False)
            report = self.inspect(False)
            require(report["migrated"] is True, PROOF)
            continuity(self.plan, data[BEFORE], report)
            return data | {AFTER: report}
        if action == "activate":
            continuity(self.plan, data[BEFORE], data[AFTER])
            self.check(True)
            return data
        if action in ("drain", "checkpoint", "verify"):
            # These steps are observations, with no schema or workload writes.
            return self.apply(action, data)
        raise seal.Refusal(PROOF)

    def failure_tag(self, after):
        payload = seal.encode([self.confirmed(), after, self.measure()])
        return hmac.digest(self.owner.key, b"failed-probe/v1\0"+payload, "sha256")

    def failure(self, after):
        progress.persist(service.ROOT/FAILED, self.failure_tag(after))

    def rollback_record(self):
        require(not os.path.lexists(service.ROOT/"activated"), PROOF)
        if not os.path.lexists(service.ROOT/FAILED):
            return self.log.complete(self.measure)
        _, entry, _ = self.log.current()
        record = entry["data"]
        tag = self.failure_tag(record[AFTER])
        require(hmac.compare_digest(tag, install.regular(service.ROOT/FAILED)), PROOF)
        return record

    def probe(self, reports, client):
        self.health(reports)
        compatibility.compare(client, reports | {"generation": self.plan["from"]["generation"]})
        session.start(self, self.files, reports, client=client)

    def accept_reports(self, reports, count, prior):
        expected = expected_report(self.plan, count)
        if count in (10, 13) and reports != expected:
            require(prior["phase"] == "intent" and prior["measured"] != self.measure(), PROOF)
            expected = expected_report(self.plan, count+1)
        compatibility.compare(reports, expected)

    def drive(self, action, reports, expected=None):
        require(action in ("plan", "advance"), PROOF)
        compatibility.recovery(self.plan[BASE], now())
        if action == "plan":
            self.preflight(reports)
            return self.plan
        if not os.path.lexists(self.directory):
            require(expected == self.log.anchor, PROOF)
            self.reserve(reports)
        count, prior, _ = self.log.current()
        redo = self.log.repeat(expected)
        if redo:
            compatibility.compare(reports, expected_report(self.plan, count-1))
            require(prior["measured"] == self.measure(), PROOF)
            return redo
        self.accept_reports(reports, count, prior)
        return self.log.advance(self.measure, self.apply, self.reconcile)

    def health(self, reports):
        require(not os.path.lexists(service.ROOT/FAILED), PROOF)
        require(not os.path.lexists(service.ROOT/"return-intent"), PROOF)
        require(self.directory.is_dir() and not os.path.lexists(service.ROOT/"activated"), PROOF)
        readiness(self.plan, reports, now())
        verified = self.log.complete(self.measure)
        require(verified.get("verified") is True and verified.get("ready") is True, PROOF)
        readiness(self.plan, reports, now())
        return {"health": "ready"}

    def start(self, reports):
        require(not os.path.lexists(service.ROOT/"return-intent"), PROOF)
        readiness(self.plan, reports, now())
        require(self.directory.is_dir(), PROOF)
        stamp = self.confirmed()
        receipt = hmac.digest(self.owner.key, b"activated/v1\0"+stamp.encode(), "sha256")
        marker = service.ROOT/"activated"
        first = not os.path.lexists(marker)
        if first:
            self.health(reports)
        else:
            require(hmac.compare_digest(install.regular(marker), receipt), PROOF)
        activate = (lambda: progress.persist(marker, receipt)) if first else None
        session.start(self, self.files, reports, activate)

    def confirmed(self):
        count, entry, stamp = self.log.current()
        require(count == len(self.log.boundaries) and entry["data"].get("verified") is True
                and entry["data"].get("ready") is True, PROOF)
        return stamp
