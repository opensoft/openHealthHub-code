"""Synthetic signing and measured-target inputs for local tests only."""
from contextlib import ExitStack
from hashlib import sha256
from importlib import import_module, util
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

PROFILE = "openhealthhub-persistent-synthetic-v1"
ROLES = ("installer", "operator", "approver", "editor", "source", "destination",
         "worker", "observer", "fence")
SERVICES = ("hub", "administration", "chart", "practice", "direct-chart",
            "direct-practice", "issuer", "vault", "witness", "pause", "observer")


def module(case, name):
    path = "persistent." + name
    case.assertIsNotNone(util.find_spec(path), "missing " + path)
    return import_module(path)


def digest(data):
    return sha256(data).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def openssl(*args, fds):
    return subprocess.check_output(
        ["/usr/bin/openssl", *args], pass_fds=fds, env={},
        stderr=subprocess.DEVNULL, timeout=5)


class Signer:
    def __init__(self, stack):
        self.key = stack.enter_context(os.fdopen(os.memfd_create("test"), "w+b"))
        self.path = f"/proc/self/fd/{self.key.fileno()}"
        openssl("genpkey", "-algorithm", "ED25519", "-out", self.path,
                fds=(self.key.fileno(),))
        self.public = openssl("pkey", "-in", self.path, "-pubout", "-outform", "DER",
                              fds=(self.key.fileno(),))

    def sign(self, message):
        with os.fdopen(os.memfd_create("test-input"), "w+b") as stream:
            stream.write(message)
            stream.flush()
            return openssl("pkeyutl", "-sign", "-rawin", "-inkey", self.path,
                           "-in", f"/proc/self/fd/{stream.fileno()}",
                           fds=(self.key.fileno(), stream.fileno()))


def fresh():
    return secrets.token_hex(32)


def target():
    return {"profile": PROFILE, "origin": "synthetic", "platform": "linux/amd64",
            "network": "loopback-only", "storage": "private-tmpfs", "published": False,
            "host_mounts": False, "watchdog": True, "postgres": 15,
            "services": {name: {"identity": fresh(), "store": fresh(),
                                "trust": fresh(), "namespace": fresh()} for name in SERVICES}}


def trial_key(stack):
    from trial_signer import TrialSigner
    return TrialSigner(stack)


def keys(case, *, trial=False):
    stack = case.enterContext(ExitStack())
    create = trial_key if trial else Signer
    return {name: create(stack) for name in (*ROLES, "release", "issuer", "vault", "replacement")}


class Reader:
    """An independent test attestor. Its key never enters a roster."""
    def __init__(self, signer, roster):
        self.signer = signer
        self.roster = roster

    def __call__(self, challenge):
        data = canonical({"challenge": challenge, "roles": self.roster})
        return data, self.signer.sign(b"openHealthHub/persistent/roster/v1\0"+data)


class Rig:
    def __init__(self, case, signers, scope, *, live=False):
        from copy import deepcopy
        self.api = module(case, "custody")
        self.signers = signers
        self.scope = scope
        self.live = live
        self.now = self.api.clock_ns() if live else 200
        self.roster = {role: {"subject": fresh(), "key": signers[role].public.hex(),
                              "generation": 1, "scope": scope, "role": role,
                              "purpose": "billing", "audience": PROFILE,
                              "valid_from": self.now-100, "expires": self.now+(600_000_000_000 if live else 100), "revoked": False}
                       for role in ROLES}
        self.vault = Reader(signers["vault"], deepcopy(self.roster))
        self.issuer = Reader(signers["issuer"], self.roster)
        self.make()

    def make(self):
        self.authority = self.api.Authority(
            self.scope, self.signers["release"].public,
            self.signers["vault"].public, self.signers["issuer"].public,
            self.vault, self.issuer, clock=self.api.clock_ns if self.live else lambda: self.now,
            native_rosters=self.live and getattr(self.signers["issuer"], "native_rosters", False) is True)

    def change(self, principal, **values):
        self.roster[principal].update(values)
        self.vault.roster[principal].update(values)
