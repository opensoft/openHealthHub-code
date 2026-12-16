"""Trusted single-target setup. No implicit route activation."""
from contextlib import contextmanager
import fcntl
import hashlib
import os
from pathlib import Path
import sys
import shutil
import stat
import hmac

import configuration
import seal
import service
from seal import require

HOME = service.ROOT/"exchange"
OCCUPIED = "ownership"
RELEASE = "release"


@contextmanager
def exclusive():
    descriptor = os.open(service.ROOT, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    except BlockingIOError:
        raise seal.Refusal("busy") from None
    finally:
        os.close(descriptor)


def report(state):
    seal.emit({"version": seal.VERSION, "schema": 1, "state": state})


def store_members(files):
    directory = HOME/RELEASE
    directory.mkdir(mode=0o700)
    for name, content in files.items():
        path = directory/name
        folder = directory
        for part in path.relative_to(directory).parts[:-1]:
            folder = folder/part
            folder.mkdir(mode=0o700, exist_ok=True)
        with path.open("xb") as output:
            output.write(content)
        path.chmod(0o500 if name == seal.BINARY else 0o400)


def intact(files):
    directory = HOME/RELEASE
    members = {directory/name: content for name, content in files.items()}
    directories = {parent for path in members for parent in path.parents
                   if parent.is_relative_to(directory)}
    for path in directories:
        private_node(path)
    expected = (directories | members.keys()) - {directory}
    for entry in directory.rglob("*"):
        require(entry in expected, RELEASE)
        expected.remove(entry)
    require(not expected, RELEASE)
    for path, content in members.items():
        mode = 0o500 if path == directory/seal.BINARY else 0o400
        require(path.lstat().st_mode & 0o7777 == mode and
                regular(path, len(content)) == content, RELEASE)


EMPTY = "empty"
RESERVED = "reserved"
STAGED = "staged"
INITIALIZED = "initialized"
INSTALLED = "installed"
REMOVING = "removing"
PROGRESS = (EMPTY, RESERVED, STAGED, INITIALIZED, INSTALLED)
RESOURCE = ("journal", "data", "socket")
RECORD = "owner"
PENDING = "owner.next"
JOURNAL = {"witness", "checkpoint", "restored"}
PROTECTED = ("postgresql.conf", "postgresql.auto.conf", "pg_hba.conf", "pg_ident.conf",
             "PG_VERSION")


def node(path):
    info = path.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_dev == HOME.lstat().st_dev and
            info.st_uid == os.getuid(), OCCUPIED)
    return info.st_ino


def private_node(path):
    identifier = node(path)
    require(stat.S_IMODE(path.lstat().st_mode) == 0o700, OCCUPIED)
    return identifier


def size_of(path, maximum):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and
            info.st_uid == os.getuid() and info.st_size <= maximum, OCCUPIED)
    return info.st_size


def regular(path, maximum=configuration.INPUT_MAX):
    size = size_of(path, maximum)
    with path.open("rb") as source:
        content = source.read(size+1)
    require(len(content) == size, OCCUPIED)
    return content


def unreadable(_):
    raise seal.Refusal(OCCUPIED)


def entries(root):
    for directory, folders, files in os.walk(root, onerror=unreadable):
        folders.sort()
        for name in (*folders, *sorted(files)):
            yield Path(directory)/name


def stopped_inventory():
    # Authenticate every stopped resource, including empty directories and modes.
    # Bound logical sizes separately from allocated tmpfs blocks.
    digest = hashlib.sha256()
    remaining = 448 << 20
    for root in ("data", "journal", "socket"):
        for item in entries(HOME/root):
            info = item.lstat()
            record = [str(item.relative_to(HOME)), info.st_mode, info.st_ino]
            if stat.S_ISDIR(info.st_mode):
                node(item)
            else:
                size = size_of(item, remaining)
                remaining -= size
                with item.open("rb") as source:
                    record.append(hashlib.file_digest(source, "sha256").hexdigest())
            digest.update(seal.encode(record))
    return digest.hexdigest()


def database_layout():
    root = HOME/"data"
    return {str(item.relative_to(root)): item.lstat().st_mode for item in entries(root)}


def confirm_restore(before, after, observed):
    root = HOME/"data"
    mode = stat.S_IFREG | 0o600
    require(before.keys() - after.keys() == observed.removed.keys() and
            after.keys() - before.keys() == observed.created.keys(), OCCUPIED)
    require(all(after[name] == before[name] for name in before.keys() & after.keys()), OCCUPIED)
    require(all(before[name] == mode for name in observed.removed), OCCUPIED)
    for name, size in observed.created.items():
        require(after[name] == mode and size_of(root/name, size) == size, OCCUPIED)


def confirm_layout(before, observed):
    after = database_layout()
    if isinstance(observed, service.Replaced):
        return confirm_restore(before, after, observed)
    if before == after:
        return
    require(isinstance(observed, dict) and len(observed) == 1, OCCUPIED)
    name, size = next(iter(observed.items()))
    require(name not in before and after == before | {name: stat.S_IFREG | 0o600}, OCCUPIED)
    require(size_of(HOME/"data"/name, size) == size, OCCUPIED)


def sync(folder):
    fd = os.open(folder, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def database_identity():
    data = HOME/"data"
    control = regular(data/"global/pg_control", 8192)
    require(len(control) == 8192, OCCUPIED)
    values = {name: seal.digest_of(regular(data/name, 1 << 20)) for name in PROTECTED}
    values["cluster"] = control[:8].hex()
    return values


def owned(home, names):
    require({item.name for item in home.iterdir()} == set(names), OCCUPIED)


def private_store():
    owned(HOME/"socket", ())
    return journal_inventory()


def journal_inventory():
    state = HOME/"journal"
    names = {item.name for item in state.iterdir()}
    require("witness" in names and names <= JOURNAL, OCCUPIED)
    evidence = {}
    for name in names:
        data = regular(state/name, service.MAX_FRAME)
        require(data and stat.S_IMODE((state/name).lstat().st_mode) == 0o600, OCCUPIED)
        evidence[name] = seal.digest_of(data)
    return evidence


class Ownership:
    def __init__(self, key):
        self.key = key

    def encode(self, phase, resources):
        require(phase in (*PROGRESS[1:], REMOVING), OCCUPIED)
        body = {"phase": phase, "resources": resources}
        mac = hmac.digest(self.key, seal.encode(body), "sha256")
        return seal.encode(body | {"tag": mac.hex()})

    def decode(self, data):
        try:
            record = configuration.parse(data)
            phase, resources = record["phase"], record["resources"]
            require(isinstance(resources, dict) and
                    hmac.compare_digest(self.encode(phase, resources), data), OCCUPIED)
        except (ValueError, KeyError, TypeError):
            raise seal.Refusal(OCCUPIED) from None
        return phase, resources

    @staticmethod
    def resources(phase):
        values = {"home": private_node(HOME)}
        if phase != RESERVED:
            values[RELEASE] = private_node(HOME/RELEASE)
        if phase in (INITIALIZED, INSTALLED):
            values.update({name: private_node(HOME/name) for name in RESOURCE})
            values["inventory"] = stopped_inventory()
            values["database"] = database_identity()
        return values

    @staticmethod
    def check_resources(prior, current):
        if "prior" in current:
            require(current.get("inventory") == prior.get("inventory"), OCCUPIED)
        for key, value in prior.items():
            if key not in ("inventory", "previous"):
                require(current.get(key) == value, OCCUPIED)

    def publish(self, phase, resources=None):
        record = HOME/RECORD
        marker = self.resources(phase) if resources is None else resources
        previous = None
        if os.path.lexists(record):
            raw = regular(record)
            previous = seal.digest_of(raw)
            _, prior = self.decode(raw)
            self.check_resources(prior, marker)
        data = self.encode(phase, marker | {"previous": previous})
        with (HOME/PENDING).open("xb") as output:
            output.write(data)
            output.flush()
            os.fsync(output)
        self.commit()

    @staticmethod
    def commit():
        (HOME/PENDING).replace(HOME/RECORD)
        sync(HOME)

    def pending(self, previous, action):
        require(action in ("apply", "walk", "remove", "walk-remove"), OCCUPIED)
        phase, resources = self.decode(regular(HOME/PENDING))
        before, prior = self.decode(previous) if previous else (EMPTY, {})
        predecessor = seal.digest_of(previous) if previous else None
        require("previous" in resources and resources["previous"] == predecessor, OCCUPIED)
        require(before in PROGRESS, OCCUPIED)
        if phase == REMOVING:
            require(action in ("remove", "walk-remove") and before != EMPTY
                    and resources.get("prior") == before, OCCUPIED)
        elif phase == before == INSTALLED:
            # A clean foreground session republishes its stopped inventory.
            require(prior.get("inventory") != resources.get("inventory"), OCCUPIED)
        else:
            require(PROGRESS.index(phase) == PROGRESS.index(before)+1, OCCUPIED)
        self.check_resources(prior, resources)
        return phase, resources

    def inspect(self, files, action=None):
        if not os.path.lexists(HOME):
            return EMPTY
        require(HOME.resolve() == HOME and node(HOME) and HOME.stat().st_mode & 0o777 == 0o700,
                OCCUPIED)
        names = {item.name for item in HOME.iterdir()}
        previous = regular(HOME/RECORD) if RECORD in names else None
        pending = PENDING in names
        if pending:
            require(previous is None or previous, OCCUPIED)
            phase, resources = self.pending(previous, action)
        else:
            require(previous, OCCUPIED)
            phase, resources = self.decode(previous)
        resources.pop("previous")
        origin = resources.pop("prior") if phase == REMOVING else phase
        require(origin in PROGRESS[1:] and resources == self.resources(origin), OCCUPIED)
        expected = names & {RECORD, PENDING}
        if origin != RESERVED:
            intact(files)
            expected.add(RELEASE)
        if origin in (INITIALIZED, INSTALLED):
            private_store()
            expected.update(RESOURCE)
        owned(HOME, expected)
        if pending:
            self.commit()
        return phase


def initialize(selection):
    for directory in RESOURCE:
        (HOME/directory).mkdir(mode=0o700)
    with service.database(HOME, True), service.service(HOME, selection, True) as (_, row):
        service.disabled(row)


def next_phase(owner, phase, selection, files):
    if phase == EMPTY:
        HOME.mkdir(mode=0o700)
        sync(service.ROOT)
    elif phase == RESERVED:
        store_members(files)
        intact(files)
    elif phase == STAGED:
        initialize(selection)
    else:
        require(phase == INITIALIZED, OCCUPIED)
        layout = database_layout()
        expected = private_store()
        with service.database(HOME, False), service.service(HOME, selection, False) as (_, row):
            service.disabled(row)
        require(layout == database_layout() and expected == private_store(), OCCUPIED)
        intact(files)
    owner.publish(PROGRESS[PROGRESS.index(phase)+1])
    return owner.inspect(files)


def acknowledge(phase):
    seal.emit({"version": seal.VERSION, "schema": 1, "state": phase, "continue": True})
    require(sys.stdin.buffer.readline(10) == b"continue\n", "stopped")


def apply(owner, phase, selection, files, interactive):
    require(phase in PROGRESS, OCCUPIED)
    while phase != INSTALLED:
        phase = next_phase(owner, phase, selection, files)
        if interactive:
            acknowledge(phase)
            require(owner.inspect(files) == phase, OCCUPIED)
    report(phase)


def remove(owner, phase, files, interactive):
    require(phase != EMPTY, OCCUPIED)
    if phase != REMOVING:
        resources = owner.resources(phase) | {"prior": phase}
        owner.publish(REMOVING, resources)
    if interactive:
        acknowledge(REMOVING)
    require(owner.inspect(files) == REMOVING and shutil.rmtree.avoids_symlink_attacks, OCCUPIED)
    shutil.rmtree(HOME)
    sync(service.ROOT)
    report(EMPTY)


def dispatch(action, owner, selection, files):
    phase = owner.inspect(files, action)
    if action == "preflight":
        require(phase == EMPTY, OCCUPIED)
        seal.emit(selection.report())
    elif action == "status":
        report(phase)
    elif action in ("apply", "walk"):
        apply(owner, phase, selection, files, action == "walk")
    elif action in ("remove", "walk-remove"):
        remove(owner, phase, files, action == "walk-remove")
    elif action == "start":
        require(phase == INSTALLED, OCCUPIED)
        marker = regular(HOME/RECORD)
        layout = database_layout()
        expected = private_store()
        observed = service.supervise(HOME, selection, expected, journal_inventory)
        confirm_layout(layout, observed)
        require(marker == regular(HOME/RECORD), OCCUPIED)
        intact(files)
        owned(HOME, {RECORD, RELEASE, *RESOURCE})
        require(private_store() == expected, OCCUPIED)
        owner.publish(INSTALLED)
    else:
        raise seal.Refusal("operation")


def operate(header, files, plan, store):
    target = service.isolation()
    selection = configuration.resolve(plan, store, target, header["digest"])
    service.prerequisites(header["inputs"])
    require(files["supervision.json"] == seal.encode(service.POLICY)+b"\n", RELEASE)
    key = hmac.digest(selection.owner, bytes.fromhex(header["signer"]), "sha256")
    with exclusive():
        require(not os.path.lexists(service.SOCKET.parent), OCCUPIED)
        try:
            dispatch(header["action"], Ownership(key), selection, files)
        except FileNotFoundError:
            raise seal.Refusal(OCCUPIED) from None
