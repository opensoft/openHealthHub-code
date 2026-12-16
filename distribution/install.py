"""Trusted single-target setup. No implicit route activation."""
from contextlib import contextmanager
import fcntl
import os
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
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with path.open("xb") as output:
            output.write(content)
        path.chmod(0o500 if name == seal.BINARY else 0o400)


def intact(files):
    directory = HOME/RELEASE
    paths = [p for p in directory.rglob("*") if not p.is_dir()]
    require(len(paths) == len(files), RELEASE)
    for name, content in files.items():
        path = directory/name
        mode = 0o500 if name == seal.BINARY else 0o400
        require(path.resolve() == path and path.is_file() and path.stat().st_nlink == 1 and
                path.stat().st_mode & 0o7777 == mode and path.read_bytes() == content, RELEASE)


EMPTY = "empty"
RESERVED = "reserved"
STAGED = "staged"
INITIALIZED = "initialized"
INSTALLED = "installed"
REMOVING = "removing"
PROGRESS = (EMPTY, RESERVED, STAGED, INITIALIZED, INSTALLED)
RESOURCE = ("journal", "data", "socket")
RECORD = "owner"
JOURNAL = {"witness", "pending", "checkpoint", "checkpoint.staged", "restored"}
PROTECTED = ("postgresql.conf", "postgresql.auto.conf", "pg_hba.conf", "pg_ident.conf",
             "PG_VERSION")


def node(path):
    info = path.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_dev == HOME.lstat().st_dev and
            info.st_uid == os.getuid(), OCCUPIED)
    return info.st_ino


def regular(path):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and
            info.st_uid == os.getuid(), OCCUPIED)
    return path.read_bytes()


def sync(folder):
    fd = os.open(folder, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def database_identity():
    data = HOME/"data"
    control = regular(data/"global/pg_control")
    require(len(control) == 8192, OCCUPIED)
    values = {name: seal.digest_of(regular(data/name)) for name in PROTECTED}
    values["cluster"] = control[:8].hex()
    return values


def owned(home, names):
    require({item.name for item in home.iterdir()} == set(names), OCCUPIED)


def private_store():
    state = HOME/"journal"
    names = {item.name for item in state.iterdir()}
    allowed = JOURNAL | {name+".new" for name in JOURNAL}
    require("witness" in names and names <= allowed, OCCUPIED)
    for name in names:
        require(regular(state/name), OCCUPIED)
    owned(HOME/"socket", ())
    for path in (HOME/"data").rglob("*"):
        require(not path.is_symlink(), OCCUPIED)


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
        values = {"home": node(HOME)}
        if phase != RESERVED:
            values[RELEASE] = node(HOME/RELEASE)
        if phase in (INITIALIZED, INSTALLED):
            values.update({name: node(HOME/name) for name in RESOURCE})
            values["database"] = database_identity()
        return values

    def publish(self, phase, resources=None):
        record = self.encode(phase, resources or self.resources(phase))
        pending = HOME/"owner.next"
        with pending.open("xb") as output:
            output.write(record)
            output.flush()
            os.fsync(output)
        pending.replace(HOME/RECORD)
        sync(HOME)

    def inspect(self, files):
        if not os.path.lexists(HOME):
            return EMPTY
        require(HOME.resolve() == HOME and node(HOME) and HOME.stat().st_mode & 0o777 == 0o700,
                OCCUPIED)
        phase, resources = self.decode(regular(HOME/RECORD))
        origin = resources.pop("prior") if phase == REMOVING else phase
        require(resources == self.resources(origin), OCCUPIED)
        names = {RECORD}
        if origin != RESERVED:
            intact(files)
            names.add(RELEASE)
        if origin in (INITIALIZED, INSTALLED):
            private_store()
            names.update(RESOURCE)
        owned(HOME, names)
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
        with service.database(HOME, False), service.service(HOME, selection, False) as (_, row):
            service.disabled(row)
    owner.publish(PROGRESS[PROGRESS.index(phase)+1])
    return owner.inspect(files)


def acknowledge(phase):
    report(phase)
    require(sys.stdin.buffer.readline(10) == b"continue\n", "stopped")


def apply(owner, phase, selection, files, interactive):
    require(phase in PROGRESS, OCCUPIED)
    while phase != INSTALLED:
        phase = next_phase(owner, phase, selection, files)
        if interactive:
            acknowledge(phase)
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
    phase = owner.inspect(files)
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
        service.supervise(HOME, selection)
    else:
        raise seal.Refusal("operation")


def operate(header, files, plan, store):
    target = service.isolation()
    selection = configuration.resolve(plan, store, target, header["digest"])
    service.prerequisites(header["inputs"])
    require(files["supervision.json"] == seal.encode(service.POLICY)+b"\n", RELEASE)
    key = hmac.digest(selection.owner, bytes.fromhex(header["signer"]), "sha256")
    with exclusive():
        require(not os.path.lexists(service.SOCKET), OCCUPIED)
        try:
            dispatch(header["action"], Ownership(key), selection, files)
        except FileNotFoundError:
            raise seal.Refusal(OCCUPIED) from None
