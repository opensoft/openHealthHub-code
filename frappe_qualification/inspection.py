"""In-place checks. Only a pass or a fixed failure stage leaves the container."""
from contextlib import contextmanager, ExitStack
from pathlib import Path
from threading import Barrier, BrokenBarrierError
from unittest.mock import patch


def clean(records, forbidden):
    for record in records:
        if any(marker in record for marker in forbidden):
            raise ValueError("prohibited retention")


def workers(observed):
    tenants = {}
    for worker, alias in observed:
        tenants.setdefault(worker, set()).add(alias)
    if len(tenants) != 2 or {0, 1} not in tenants.values():
        raise ValueError("worker coverage")


def observed_call(api, barrier, statuses, expected):
    def dispatch(role, path, body):
        if any(body.get(k) != v for k, v in expected.items()):
            raise AssertionError("unexpected management request")
        try:
            barrier.wait()
        except BrokenBarrierError as exc:
            raise AssertionError("missing concurrent dispatch") from exc
        result = api(role, path, body)
        statuses.append(result[0])
        return result
    return dispatch


@contextmanager
def paired(pilots, outcomes, timeout=2, **expected):
    """Require both requests at the independent observer before either reaches Rust."""
    barrier = Barrier(2, timeout=timeout)
    statuses = []
    with ExitStack() as stack:
        for pilot in pilots:
            observer = observed_call(pilot.api, barrier, statuses, expected)
            stack.enter_context(patch.object(pilot, "api", observer))
        yield
    if sorted(statuses) != sorted(outcomes):
        raise AssertionError("missing or unexpected service outcomes")


def cached(client):
    for key in client.scan_iter():
        yield key
        kind = client.type(key)
        if kind == b"string":
            yield client.get(key) or b""
        elif kind == b"hash":
            for field, value in client.hscan_iter(key):
                yield field
                yield value
        elif kind == b"list":
            yield from client.lrange(key, 0, -1)
        elif kind == b"set":
            yield from client.sscan_iter(key)
        elif kind == b"zset":
            yield from client.zrange(key, 0, -1)
        elif kind != b"none":
            raise ValueError("unknown cache type")


def rows(db):
    for table in ("tabActivity Log", "tabError Log", "tabAccess Log", "tabSessions",
                  "tabCommunication", "tabComment", "tabVersion", "tabScheduled Job Log",
                  "inspection_control"):
        for row in db.sql("SELECT * FROM `" + table + "`"):
            yield str(row).encode()


def inspect(db, site, forbidden):
    import redis
    caches = [redis.Redis(host="127.0.0.1", db=n, socket_timeout=3) for n in range(3)]
    marker = b"synthetic-inspection-control"
    db.sql("CREATE TEMPORARY TABLE inspection_control (sample VARBINARY(128))")
    db.sql("INSERT INTO inspection_control VALUES (%s)", (marker,))
    caches[0].set("inspection_control", marker)
    try:
        for stream in (rows(db), cached(caches[0])):
            if not any(marker in value for value in stream):
                raise ValueError("inspection control")
    finally:
        db.sql("DELETE FROM inspection_control")
        caches[0].delete("inspection_control")
    try:
        clean(rows(db), forbidden)
    finally:
        db.sql("DROP TEMPORARY TABLE inspection_control")
    for cache in caches:
        clean(cached(cache), forbidden)
    for root in (Path("../logs"), Path(site)):
        clean((p.read_bytes() for p in root.rglob("*") if p.is_file()), forbidden)
