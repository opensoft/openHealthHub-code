"""Apply the verified executable within an already locked installation."""
import json
import os
import re
import stat
import subprocess

import service
import session

import install
import seal
from seal import require


def switch(path, source, destination):
    require(path.resolve() == path and stat.S_IMODE(path.lstat().st_mode) == 0o500,
            install.OCCUPIED)
    current = install.regular(path, seal.LIMIT)
    if current == destination:
        return
    require(current == source, install.RELEASE)
    work = path.with_name(path.name+".stage")
    with work.open("xb") as output:
        output.write(destination)
        output.flush()
        os.fchmod(output.fileno(), 0o500)
        os.fsync(output.fileno())
    work.replace(path)
    install.sync(path.parent)
    require(install.regular(path, seal.LIMIT) == destination, install.RELEASE)


LEDGER = "ledger"


def invoke(binary, packet, mode="upgrade"):
    with os.fdopen(os.memfd_create("reviewed-upgrade"), "wb") as stream:
        stream.write(binary)
        stream.flush()
        fd = stream.fileno()
        return subprocess.run([f"/proc/self/fd/{fd}", mode], pass_fds=(fd,),
                              env=service.CHILD_ENV, cwd=install.HOME/"journal",
                              input=packet, capture_output=True, timeout=15, check=False)


def inspect(selection, binary, plan, apply):
    message = {"plan": seal.digest_of(seal.encode(plan)), "apply": apply,
               "revision": plan["baseline"]["revision"], "generation": plan["to"]["generation"]}
    result = invoke(binary, seal.encode(selection.boot)+b"\n"+seal.encode(message)+b"\n")
    return decode(result, apply)


def offline(selection, binary):
    cluster = bytes.fromhex(install.database_identity()["cluster"])
    request = seal.encode(selection.boot)+b"\n"+seal.encode(int.from_bytes(cluster, "little"))+b"\n"
    return decode(invoke(binary, request, "preflight"), False)


def decode(result, apply):
    require(result.returncode == 0 and result.stdout.endswith(b"\n") and
            result.stdout.count(b"\n") == 1 and len(result.stdout) <= 2048, LEDGER)
    try:
        report = json.loads(result.stdout)
    except ValueError as exc:
        raise seal.Refusal(LEDGER) from exc
    require(isinstance(report, dict) and type(report.get("migrated")) is bool and
            (not apply or report["migrated"]), LEDGER)
    return report


def relation(raw):
    require(re.fullmatch(rb"base/[1-9]\d*/[1-9]\d*\|8192\n", raw), LEDGER)
    return {raw.split(b"|")[0].decode("ascii"): 8192}


def runtime(ready, report, actual, expected):
    require(actual == expected and ready.get("path") == "paused" and
            ready.get("retired") is False, LEDGER)
    for key in ("revision", "decisions", "jobs", "receipts", "held", "consumed", "generation", "expires"):
        require(ready[key] == report[key], LEDGER)


def execute(owner, selection, binary, plan, apply, *, probe=False):
    marker = install.regular(install.HOME/install.RECORD)
    layout = install.database_layout()
    journal = install.private_store()
    created = None
    with service.database(install.HOME, False):
        report = inspect(selection, binary, plan, apply)
        if probe:
            with service.service(install.HOME, selection, False) as (proc, ready):
                runtime(ready, report, session.executable(proc), seal.digest_of(binary))
        if report["migrated"]:
            location = service.checked(service.PG/"psql", "-XAtq", "-h", service.SOCKET,
                                       "-d", "postgres", "-c",
                                       "SELECT pg_relation_filepath(oid),pg_relation_size(oid) "
                                       "FROM pg_class WHERE oid='public.exchange_upgrade_v1'::regclass "
                                       "AND relkind='r' AND relpersistence='p' AND relnatts=6")
            created = relation(location)
    install.confirm_layout(layout, created)
    require(marker == install.regular(install.HOME/install.RECORD) and
            install.private_store() == journal, install.OCCUPIED)
    owner.publish(install.INSTALLED)
    return report
