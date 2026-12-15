"""In-place checks. Only a pass or a fixed failure stage leaves the container."""
from pathlib import Path


def clean(records, forbidden):
    for record in records:
        if any(marker in record for marker in forbidden):
            raise ValueError("prohibited retention")


def workers(observed):
    if len(set(observed)) != 2 or len(observed) < 3:
        raise ValueError("worker coverage")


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
    clean(rows(db), forbidden)
    for cache in caches:
        clean(cached(cache), forbidden)
    for root in (Path("../logs"), Path(site)):
        clean((p.read_bytes() for p in root.rglob("*") if p.is_file()), forbidden)
