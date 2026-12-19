"""PD6/PD7. Observe from outside the sender. Resume requires separate authority."""
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import secrets
import shutil
import tarfile
import tempfile
import sys

from persistent.custody import token
from persistent.endurance import elapsed, number

# The 014 receiver uses its sibling incidents module. Load only the two
# committed modules in the pinned, isolated target.
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "operations"))
try:
    from operations import telemetry
finally:
    sys.path.pop(0)

HISTORIES = ("source", "practice", "receipts", "spent", "revocations",
             "checkpoint", "witness", "ledger")
CHECKS = {"verified", "authority", "readable", "paused", "prior_fenced", "exclusive"}


def require(value):
    if not value:
        raise ValueError("recovery held")


class Monitor:
    """One primary notice per incident. Escalate on the next unacknowledged tick."""
    def __init__(self, key, alert, primary=None, backup=None):
        from persistent.custody import valid_key
        self.responders = {}
        if primary is not None or backup is not None:
            require(valid_key(primary) and valid_key(backup) and primary != backup)
            self.responders = {"primary": primary, "backup": backup}
        self.epoch = secrets.token_bytes(32)
        self.start = elapsed()
        self.receiver = telemetry.Receiver(key, self.start)
        self.emit = alert
        self.last = -1
        self.notices = {}
        self.acked = set()
        self.escalation_failed = False
        self.issued = {}

    def publish(self, item):
        cause = item["cause"]
        self.notices[cause] = item
        self.issued[cause] = self.start + self.last*telemetry.PERIOD
        self.emit(item.copy())

    def timely(self, item):
        cause = item["cause"]
        start = self.issued.get(cause)
        return (start is not None and start <= elapsed() < start+telemetry.PERIOD
                and self.notices.get(cause) == item and item["id"] not in self.acked)

    def receipt(self, notice):
        return b"openHealthHub/persistent/ack/v1\0" + self.epoch + telemetry.encode(notice)

    def acknowledge(self, notice, proof):
        from persistent.custody import signed
        if type(notice) is not dict or type(notice.get("cause")) is not str:
            return False
        item = self.notices.get(notice["cause"])
        if (not item or item != notice or not number(notice.get("id"))
                or not self.responders or not self.timely(item)):
            return False
        try:
            signed(self.responders[item["to"]], proof, self.receipt(item))
        except ValueError:
            return False
        # Verification consumes real time. Neither a delayed poll nor a slow
        # verifier can extend an issued response window.
        if not self.timely(item):
            return False
        self.acked.add(item["id"])
        return True

    def sample(self, packet):
        now = elapsed()
        slot = (now-self.start)//telemetry.PERIOD
        require(slot > self.last)
        self.last = slot
        view = self.receiver.poll(now, packet)
        # Incident recovery and operator receipt are separate facts.
        if any(n["to"] == "backup" and n["id"] not in self.acked for n in self.notices.values()):
            self.escalation_failed = True
        for cause in view["cleared"]:
            self.issued.pop(cause)
            item = self.notices.pop(cause)
            self.acked.discard(item["id"])
        # Publish replaces notices. Snapshot the original recipients for this poll.
        for item in self.notices.copy().values():
            if item["to"] == "primary" and item["id"] not in self.acked:
                self.publish(item | {"to": "backup"})
        for i, cause in enumerate(view["opened"]):
            item = {"id": slot*16+i, "cause": cause, "to": "primary"}
            self.publish(item)
        return view


def stop(pause, fence, observe):
    """Operator action through independent channels. Never called by Monitor."""
    try:
        if pause() is True and observe() is True:
            return "paused"
    except Exception:
        pass
    fence()
    require(observe() is True)
    return "fenced"


def emergency(session, prove):
    """Invoke only the independently provisioned stop capability."""
    session.external_stop.fence(prove)
    require(session.process is None and (session.folder / "external-stop").is_file())
    return "fenced"


class Drill:
    """Start at the first independent fault observation, before recovery work."""
    resumed = False

    def __init__(self, witness):
        self.start = elapsed()
        require(type(witness) is dict and witness.keys() == {*HISTORIES, "generation", "pending"})
        require(all(token(witness[k]) for k in HISTORIES))
        require(number(witness["generation"]) and witness["generation"] > 0
                and number(witness["pending"]))
        self.expected = witness.copy()
        self.started_check = self.confirmed = False

    def verify(self, restored, safety):
        require(not self.started_check)
        self.started_check = True
        require(type(restored) is dict and restored == self.expected)
        require(number(restored["generation"]) and number(restored["pending"]))
        require(type(safety) is dict and safety.keys() == CHECKS)
        require(all(flag is True for flag in safety.values()))
        duration = elapsed()-self.start
        require(number(duration) and duration <= 3_600_000)
        self.confirmed = True
        return duration

    def handback(self, *, approved, exclusive, compatible, checkpoint, pending, path):
        require(self.confirmed and approved is exclusive is compatible is True)
        require(path in ("direct", "persistent") and checkpoint == self.expected["checkpoint"])
        require(number(pending) and pending == self.expected["pending"] == 0)
        self.confirmed = False
        return "eligible for separate resume review"


def sealed_journal(checkpoint, code, actual):
    return (token(checkpoint) and type(code) is int and code == 0
            and actual == checkpoint.encode())


def exclusive(exit_code, blocked):
    require(type(exit_code) is int and exit_code == 1 and blocked is True)


def observe_round(expected, report, prior, challenge):
    require(telemetry.encode(expected) == telemetry.encode(report))
    require(report["paused"] is report["fenced"] is True)
    require(token(prior) and token(challenge) and prior != challenge)


class Handover:
    """Detached, single-use decision for this exact restored sender and path."""
    def __init__(self, public, row, expires):
        require(number(expires) and elapsed() < expires <= elapsed()+10000)
        require(row.keys() == {"scope", "checkpoint", "worker", "generation", "path", "origin"})
        require(row["path"] == "persistent" and number(row["generation"]) and row["generation"] > 1)
        require(all(token(row[k]) for k in ("scope", "checkpoint", "worker", "origin")))
        self.public, self.row, self.expires = public, telemetry.encode(row), expires
        self.request = b"openHealthHub/persistent/handback/v1\0" + telemetry.encode(
            {"row": row, "expires": expires, "nonce": secrets.token_hex(32)})
        self.consumed = False

    def consume(self, current, proof):
        from persistent.custody import signed
        require(not self.consumed)
        self.consumed = True
        require(telemetry.encode(current) == self.row)
        signed(self.public, proof, self.request)
        require(elapsed() < self.expires)
        return True


# One private, in-memory transfer between the two disposable PG15 targets.
# Never put bootstrap material in the database archive.
CHUNK = 32 * 1024
LIMIT = 16 * 1024 * 1024


class Transfer:
    def __init__(self):
        self.parts = []
        self.total = self.cursor = 0
        self.digest = None
        self.closed = False

    def put(self, index, data):
        require(not self.closed and not self.digest and number(index) and index == len(self.parts))
        require(type(data) is bytes and 0 < len(data) <= CHUNK
                and self.total + len(data) <= LIMIT and index < LIMIT // CHUNK)
        self.parts.append(data)
        self.total += len(data)

    def seal(self, digest):
        require(not self.closed and self.parts and not self.digest)
        require(sha256(b"".join(self.parts)).hexdigest() == digest)
        self.digest = digest

    def take(self, index):
        require(not self.closed and self.digest and number(index)
                and self.cursor == index < len(self.parts))
        self.cursor += 1
        return self.parts[index]

    def discard(self):
        self.parts.clear()
        self.closed = True


# Distinctive, fixed strings present in the installed synthetic facts fixture.
# Keep the private values and bytes inside the fixture boundary.
MARKERS = (b"encounter-diagnosis", b"confirm_all_diagnoses", b"2026-12-12T10:00:00Z",
           b"http://hl7.org/fhir/sid/icd-10-cm", b"SYN-")


def check_private(data):
    require(type(data) is bytes and all(marker not in data for marker in MARKERS))


def check_backup(raw):
    """Inspect the decompressed stream, including markers split between blocks."""
    import gzip
    require(type(raw) is bytes and 0 < len(raw) <= LIMIT)
    carry, total = b"", 0
    length = max(map(len, MARKERS))
    with gzip.GzipFile(fileobj=BytesIO(raw)) as source:
        while block := source.read(65536):
            total += len(block)
            require(total <= 144*1024*1024)
            check_private(carry + block)
            carry = block[-length:]
    require(total > 0)


def cold_image(directory):
    require(directory.resolve() == directory and not (directory / "postmaster.pid").exists())
    buffer = BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz", compresslevel=1) as archive:
        for path in sorted(directory.rglob("*")):
            require(not path.is_symlink() and (path.is_file() or path.is_dir()))
            archive.add(path, arcname=str(path.relative_to(directory)), recursive=False)
            require(buffer.tell() <= LIMIT)
    raw = buffer.getvalue()
    require(0 < len(raw) <= LIMIT)
    return raw


def install_copy(directory, raw, digest):
    """Only a bounded, stopped cluster into an absent private directory."""
    require(directory.resolve() == directory and not directory.exists())
    require(type(raw) is bytes and 0 < len(raw) <= LIMIT and sha256(raw).hexdigest() == digest)
    check_backup(raw)
    names = set()
    total = 0
    try:
        with tarfile.open(fileobj=BytesIO(raw), mode="r:gz") as archive:
            for member in archive:
                path = Path(member.name)
                require(str(path) == member.name and path.parts and not path.is_absolute()
                        and ".." not in path.parts and path not in names and len(names) < 10000)
                require((member.isfile() or member.isdir()) and not member.issparse()
                        and not member.linkname and number(member.size))
                total += member.size
                require(total <= 128*1024*1024)
                names.add(path)
            require(Path("postmaster.pid") not in names and Path("global/pg_control") in names)
            for member in ("PG_VERSION", "global/pg_control"):
                entry = archive.getmember(member)
                require(entry.isfile() and entry.size > 0)
            require(archive.extractfile("PG_VERSION").read(8) == b"15\n")
            with tempfile.TemporaryDirectory(dir=directory.parent) as temp:
                stage = Path(temp) / "cluster"
                stage.mkdir(mode=0o700)
                for item in archive.getmembers():
                    dest = stage / item.name
                    if item.isdir():
                        dest.mkdir(mode=0o700)
                    else:
                        with dest.open("xb") as stream:
                            shutil.copyfileobj(archive.extractfile(item), stream)
                        dest.chmod(0o600)
                require(not directory.exists() and not directory.is_symlink())
                stage.rename(directory)
    except (tarfile.TarError, OSError, EOFError, KeyError) as error:
        raise ValueError("recovery held") from error
