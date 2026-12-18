"""Fresh synthetic role checks. No route grants, token cache or sending capability."""
import ctypes as c
from dataclasses import dataclass
from functools import lru_cache
from hashlib import sha256
from pathlib import Path
import json
import secrets
import subprocess
from threading import Lock
import time

from distribution import seal

PROFILE = "openhealthhub-persistent-synthetic-v1"
ROSTER = b"openHealthHub/persistent/roster/v1\0"
REQUEST = b"openHealthHub/persistent/action/v1\0"
DUTIES = {
    "install": "installer", "pause": "operator", "edit": "editor",
    "publish": "approver", "resume": "approver",
    "source-grant": "source", "destination-grant": "destination",
    "observe": "observer", "fence": "fence", "deliver": "worker",
}
ROLES = frozenset(DUTIES.values())
FIELDS = frozenset(("subject", "key", "generation", "scope", "role", "purpose",
                    "audience", "valid_from", "expires", "revoked"))
DER = bytes.fromhex("302a300506032b6570032100")


def require(ok):
    if not ok:
        raise ValueError("authority")


def valid_key(key):
    return (type(key) is bytes and len(key) == 44 and key.startswith(DER)
            and any(key[12:]))


def token(value):
    return (type(value) is str and len(value) == 64
            and all(c in "0123456789abcdef" for c in value) and value != "0"*64)


def clock_ns():
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME)


def signed(key, signature, message):
    require(type(signature) is bytes and len(signature) == 64)
    require(seal.authentic(key, signature, message))


@dataclass(frozen=True, repr=False)
class Credential:
    subject: str
    key: bytes
    generation: int
    valid_from: int
    expires: int
    revoked: bool

    @classmethod
    def read(cls, row, scope, role):
        require(type(row) is dict and row.keys() == FIELDS)
        require(row["role"] == role and row["scope"] == scope)
        require(row["purpose"] == "billing" and row["audience"] == PROFILE)
        require(token(row["subject"]) and type(row["revoked"]) is bool)
        for field in ("valid_from", "expires", "generation"):
            require(type(row[field]) is int and 0 <= row[field] < 2**63)
        require(row["generation"] > 0 and row["valid_from"] < row["expires"])
        key = seal.material(row["key"], 44, "authority")
        require(valid_key(key) and key.hex() == row["key"])
        return cls(row["subject"], key, row["generation"], row["valid_from"],
                   row["expires"], row["revoked"])

    def follows(self, prior, retired):
        require(self.subject == prior.subject)
        require(self.valid_from >= prior.valid_from and self.expires <= prior.expires)
        if self.generation == prior.generation:
            require(self.key == prior.key)
        else:
            require(self.generation == prior.generation + 1 and self.key != prior.key)
            retired.add(prior.key)


@lru_cache(maxsize=1)
def roster_library():
    """Only cache the pinned target provider. No reader result or key survives."""
    library = Path("/usr/lib/x86_64-linux-gnu/libcrypto.so.3")
    pin = "aa01e614af634bc7c8b678c9250b5c4f613c61989bacf0a5d6aed6570e7dcabd"
    require(library.resolve() == library and sha256(library.read_bytes()).hexdigest() == pin)
    api = c.CDLL(str(library))
    ptr, buf, size = c.c_void_p, c.c_char_p, c.c_size_t

    def bind(name, result, *args):
        fn = getattr(api, "EVP_"+name)
        fn.argtypes = args
        fn.restype = result

    bind("PKEY_new_raw_public_key_ex", ptr, ptr, buf, ptr, buf, size)
    bind("PKEY_free", None, ptr)
    bind("MD_CTX_new", ptr)
    bind("MD_CTX_free", None, ptr)
    bind("DigestVerifyInit", c.c_int, ptr, ptr, ptr, ptr, ptr)
    bind("DigestVerify", c.c_int, ptr, buf, size, buf, size)
    return api


def verify_roster(key, signature, message):
    require(valid_key(key) and type(signature) is bytes and len(signature) == 64)
    require(type(message) is bytes and message.startswith(ROSTER))
    api = roster_library()
    public = api.EVP_PKEY_new_raw_public_key_ex(None, b"ED25519", None, key[len(DER):], 32)
    require(public)
    try:
        ctx = api.EVP_MD_CTX_new()
        require(ctx)
        try:
            require(api.EVP_DigestVerifyInit(ctx, None, None, None, public) == 1)
            require(api.EVP_DigestVerify(ctx, signature, len(signature), message, len(message)) == 1)
        finally:
            api.EVP_MD_CTX_free(ctx)
    finally:
        api.EVP_PKEY_free(public)


def attested(read, root, challenge, *, native=False):
    raw, signature = read(challenge)
    require(type(raw) is bytes and 0 < len(raw) <= 16384)
    if native:
        verify_roster(root, signature, ROSTER + raw)
    else:
        signed(root, signature, ROSTER + raw)
    envelope = json.loads(raw.decode("ascii"))
    require(type(envelope) is dict and envelope.keys() == {"challenge", "roles"})
    require(seal.encode(envelope) == raw and envelope["challenge"] == challenge)
    return envelope["roles"]


class BootClock:
    """A rewind invalidates this trust context even if the clock catches up."""

    def __init__(self, read):
        self.read = read
        self.last = 0
        self.lost = False

    def check(self, start, end):
        now = self.read()
        if type(now) is not int or now < self.last:
            self.lost = True
        require(not self.lost)
        self.last = now
        require(start <= now < end)


class ExternalStop:
    """A pre-provisioned, independent challenge channel that can only fence.

    The isolated controller owns the stop key, expiry and fixed target action.
    A signature on this domain cannot publish a route or resume its writer.
    """

    def __init__(self, scope, public, clock, start, end, fence_target):
        require(token(scope) and valid_key(public) and callable(fence_target))
        require(type(start) is int and type(end) is int and 0 <= start < end)
        self._scope = scope
        self._public = public
        self._clock = BootClock(clock)
        self._bounds = start, end
        self._fence_target = fence_target
        self._lock = Lock()

    def fence(self, prove):
        require(self._lock.acquire(blocking=False))
        try:
            self._clock.check(*self._bounds)
            challenge = b"openHealthHub/persistent/stop/v1\0" + seal.encode({
                "action": "fence", "scope": self._scope, "audience": PROFILE,
                "nonce": secrets.token_hex(32),
            })
            signed(self._public, prove(challenge), challenge)
            self._clock.check(*self._bounds)
            self._fence_target()
        except (ValueError, LookupError, TypeError, OSError, RuntimeError,
                StopIteration, subprocess.SubprocessError):
            raise ValueError("authority") from None
        finally:
            self._lock.release()


class Authority:
    """Check one action against two independently pinned, live synthetic readers.

    The trusted harness provides the readers and boot clock. Every invocation
    challenges both readers before and after checking possession. Recheck at
    each effect. Success returns no transferable credential. This in-memory
    guard cannot stand in for the durable witness across process restarts.
    """

    def __init__(self, scope, release, vault_key, issuer_key, vault, issuer, *,
                 clock=clock_ns, native_rosters=False):
        require(type(native_rosters) is bool)
        self._native_rosters = native_rosters
        roots = release, vault_key, issuer_key
        require(token(scope) and all(valid_key(key) for key in roots))
        require(len(set(roots)) == 3 and vault is not issuer)
        self.scope = scope
        self.release = release
        self._readers = ((vault, vault_key), (issuer, issuer_key))
        self._reserved = set(roots)
        self._seen = {}
        self._revoked = set()
        self._clock = BootClock(clock)
        self._lock = Lock()

    def _roster(self, read, key, challenge):
        rows = attested(read, key, challenge, native=self._native_rosters)
        require(type(rows) is dict and rows.keys() == ROLES)
        roster = {r: Credential.read(row, self.scope, r) for r, row in rows.items()}
        # Either authenticated reader can stop a role. A later agreement or
        # key rotation must never clear that denial in this trust context.
        self._revoked.update(r for r, item in roster.items() if item.revoked)
        return roster

    def _current(self, role):
        challenge = secrets.token_hex(32)
        roster, other = (self._roster(read, key, challenge) for read, key in self._readers)
        require(roster == other)
        require(len({item.subject for item in roster.values()}) == len(ROLES))
        keys = {item.key for item in roster.values()}
        blocked = self._reserved.copy()
        for r, prior in self._seen.items():
            roster[r].follows(prior, blocked)
        require(len(keys) == len(ROLES) and not blocked.intersection(keys))
        self._seen, self._reserved = roster, blocked
        current = roster[role]
        self._clock.check(current.valid_from, current.expires)
        require(role not in self._revoked)
        return current

    def require(self, action, context, prove, *, actors=None):
        """Fail closed even when a reader or prover disappears mid-check."""
        require(type(action) is str and action in DUTIES and token(context))
        require(self._lock.acquire(blocking=False))
        try:
            role = DUTIES[action]
            actor = self._current(role)
            request = REQUEST + seal.encode({
                "nonce": secrets.token_hex(32), "scope": self.scope, "role": role,
                "subject": actor.subject, "generation": actor.generation,
                "action": action, "context": context, "purpose": "billing",
                "audience": PROFILE,
            })
            signed(actor.key, prove(request), request)
            require(self._current(role) == actor)
            if actors is not None:
                actors[role] = actor
        except (ValueError, LookupError, TypeError, OverflowError, OSError,
                RuntimeError, StopIteration, subprocess.SubprocessError):
            raise ValueError("authority") from None
        finally:
            self._lock.release()

    def stop_identity(self):
        require(self._lock.acquire(blocking=False))
        try:
            return self._current("fence")
        finally:
            self._lock.release()

    def recheck(self, actors):
        """A final joint observation prevents mixing different roster generations."""
        require(actors and self._lock.acquire(blocking=False))
        try:
            self._current(next(iter(actors)))
            for role, actor in actors.items():
                require(self._seen[role] == actor and role not in self._revoked)
                self._clock.check(actor.valid_from, actor.expires)
        except (ValueError, LookupError, TypeError, OverflowError, OSError,
                RuntimeError, StopIteration, subprocess.SubprocessError):
            raise ValueError("authority") from None
        finally:
            self._lock.release()
