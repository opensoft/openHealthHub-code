"""Trusted single-target setup. No implicit route activation."""
from contextlib import contextmanager
import fcntl
import os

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


def apply(selection, files):
    HOME.mkdir(mode=0o700)
    store_members(files)
    intact(files)
    for directory in ("journal", "socket"):
        (HOME/directory).mkdir(mode=0o700)
    with service.database(HOME, True), service.service(HOME, selection, True) as (_, row):
        service.disabled(row)
    with (HOME/"installed").open("xb") as record:
        record.write(selection.owner)
    report("installed")


def operate(header, files, plan, store):
    target = service.isolation()
    selection = configuration.resolve(plan, store, target, header["digest"])
    service.prerequisites(header["inputs"])
    require(files["supervision.json"] == seal.encode(service.POLICY)+b"\n", RELEASE)
    action = header["action"]
    with exclusive():
        require(not os.path.lexists(service.SOCKET), OCCUPIED)
        if action in ("preflight", "apply"):
            require(not os.path.lexists(HOME), OCCUPIED)
            if action == "preflight":
                seal.emit(selection.report())
                return
            apply(selection, files)
            return
        require(action == "start", "operation")
        require(HOME.resolve() == HOME and (HOME/"installed").read_bytes() == selection.owner,
                OCCUPIED)
        intact(files)
        service.supervise(HOME, selection)
