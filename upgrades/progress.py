"""Authenticated, bounded transition records outside the recovery database."""
import hashlib
import hmac
import json
import os
import stat

import install
import seal
from seal import require

STEPS = ("prepare", "drain", "checkpoint", "migrate", "activate", "verify", "handback")
PHASES = ("intent", "applied", "verified")
CONFLICT = "progress"
LIMIT = 16384


def persist(path, raw):
    require(len(raw) <= LIMIT and not os.path.lexists(path), CONFLICT)
    with path.open("xb") as file:
        os.fchmod(file.fileno(), 0o600)
        file.write(raw)
        file.flush()
        os.fsync(file.fileno())
    install.sync(path.parent)


class Progress:
    def __init__(self, folder, key, plan):
        self.folder = folder
        self.key = key
        self.anchor = seal.digest_of(seal.encode(plan))
        self.boundaries = [(step, phase) for step in STEPS for phase in PHASES]

    def pack(self, entry):
        body = seal.encode(entry)
        tag = hmac.digest(self.key, b"upgrade-progress-v1\0"+body, hashlib.sha256)
        return tag + body

    def read(self, path, parent, index):
        raw = install.regular(path, LIMIT)
        require(stat.S_IMODE(path.lstat().st_mode) == 0o600, CONFLICT)
        try:
            entry = json.loads(raw[32:])
        except (ValueError, RecursionError) as exc:
            raise seal.Refusal(CONFLICT) from exc
        require(hmac.compare_digest(raw, self.pack(entry)) and entry["parent"] == parent and
                (entry["action"], entry["phase"]) == self.boundaries[index], CONFLICT)
        return entry, seal.digest_of(raw)

    def current(self):
        require(self.folder.resolve() == self.folder and
                stat.S_IMODE(self.folder.lstat().st_mode) == 0o700 and
                self.folder.stat().st_uid == os.getuid(), CONFLICT)
        names = sorted(self.folder.iterdir())
        require(len(names) <= len(self.boundaries), CONFLICT)
        entry, stamp = None, self.anchor
        for i, path in enumerate(names):
            require(path.name == f"{i:02}", CONFLICT)
            entry, stamp = self.read(path, stamp, i)
        return len(names), entry, stamp

    def complete(self, observe):
        count, entry, _ = self.current()
        require(count == len(self.boundaries) and entry["measured"] == observe(), CONFLICT)
        return entry["data"]

    def repeat(self, expected):
        _, entry, stamp = self.current()
        if expected == stamp:
            return None
        require(entry and expected == entry["parent"], CONFLICT)
        return self.status(entry, stamp)

    def advance(self, observe, effect, reconcile=None):
        count, prior, parent = self.current()
        measured = observe()
        changed = prior and prior["measured"] != measured
        if count == len(self.boundaries):
            require(not changed, CONFLICT)
            return self.status(prior, parent)
        step, phase = self.boundaries[count]
        data = prior["data"] if prior else {}
        if changed:
            require(phase == "applied" and reconcile is not None, CONFLICT)
            data = reconcile(step, data)
            measured = observe()
        elif phase == "applied":
            data = effect(step, data)
            measured = observe()
        entry = {"action": step, "phase": phase, "measured": measured,
                 "data": data, "parent": parent}
        raw = self.pack(entry)
        persist(self.folder/f"{count:02}", raw)
        return self.status(entry, seal.digest_of(raw))

    def status(self, entry, stamp):
        pair = (entry["action"], entry["phase"])
        return {"action": pair[0], "phase": pair[1], "stamp": stamp,
                "complete": pair == self.boundaries[-1]}
