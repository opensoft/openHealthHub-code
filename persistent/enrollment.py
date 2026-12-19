"""Measure synthetic enrollment from the external engine and installed site inventory."""
from copy import deepcopy
from hashlib import sha256
import json
import os
from threading import local

from installed import run as sites
from persistent.guardian import engine, subject

local_inventory = local()


def remember(rows):
    local_inventory.rows = deepcopy(rows)


class Enrollment:
    def __init__(self, inspect):
        self.inspect = inspect
        self.initial = deepcopy(inspect())

    def read(self):
        current = self.inspect()
        sites.require(current == self.initial)
        return current


def token(domain, value):
    return sha256(json.dumps([domain, value], sort_keys=True).encode()).hexdigest()


def observe(peer, writer, image):
    rows = local_inventory.rows
    names = [*peer.names, writer]
    sites.require(len(set(names)) == 7 and all(p.poll() is None for p in peer.sites))
    found = json.loads(engine("container", "inspect", *names))
    sites.require(len(found) == 7)
    keys = []
    for name, actual in zip(names, found):
        sites.require(actual["State"]["Running"])
        expected = image if name == writer else sites.IMAGE
        keys.append(subject(name, expected, actual))
    sites.require(len(set(keys)) == 7)
    records = {}
    for n, service in ((0, "chart"), (1, "practice"), (4, "direct-chart"), (5, "direct-practice")):
        row = rows[n]
        sites.require(names[n].endswith(f"-{n//2}-"+row["role"]))
        records[service] = dict(identity=token("identity", [keys[n], row["site"]]),
                                store=token("store",row["ledger"]),
                                namespace=token("namespace",row["mount"]),
                                trust=token("trust",row[row["role"]+"_signer"]))
    records["hub"] = dict(identity=token("identity", keys[-1]),
                          store=token("store", [keys[-1], found[-1]["HostConfig"]["Tmpfs"]]),
                          namespace=token("namespace", found[-1]["State"]["Pid"]),
                          trust=token("trust",peer.signer.public.hex()))
    if hasattr(peer, "roles"):
        for service, role in (("witness","approver"),("pause","fence"),("observer","observer")):
            holder = peer.roles[role]
            info = os.fstat(holder.key.fileno())
            records[service] = dict(identity=token("identity",holder.public.hex()),
                                    store=token("store",info.st_ino),
                                    namespace=token("namespace",[os.getpid(),holder.key.fileno()]),
                                    trust=token("trust",holder.public.hex()))
    return records
