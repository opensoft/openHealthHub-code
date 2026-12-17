"""Read-only collector for a single synthetic installation."""
from telemetry import COUNTERS, FLAGS, number, require, validate

PROBE = """
import subprocess
running = [p.parent/'exe' for p in Path('/proc').glob('[0-9]*/comm')
           if p.read_text().strip() == 'recovery']
image = digest(running[0].read_bytes()) if len(running) == 1 else None
sql = "SELECT encode(sha256(body),'hex') FROM public.recovery WHERE singleton"
try:
    psql = ['/usr/lib/postgresql/15/bin/psql', '-XAtq', '-h', '/tmp/source/socket',
            '-d', 'postgres', '-c', sql]
    reply = subprocess.run(psql, env={'PGOPTIONS': '-c default_transaction_read_only=on'},
                           check=True, capture_output=True, timeout=2)
    storage = reply.stdout == (digest((root/'exchange/journal/witness').read_bytes())+'\\n').encode()
except (OSError, subprocess.SubprocessError):
    storage = False
out([image, storage])
"""


def snapshot(published, paused, queued, signals, *, held=0, uncertain=0, expired=0,
             rejected=0, progress=0, disposal="pending"):
    require(type(published) is bool and type(paused) is bool and signals.keys() == set(FLAGS))
    route = "active" if number(queued, 64) else "idle"
    if not published:
        route = "disabled"
    elif paused:
        route = "paused"
    eligible = route == "active" and all(signals.values()) and not uncertain and not expired
    return validate(signals | {"route": route, "authorized": queued if eligible else 0,
                    "queued": queued, "held": held, "uncertain": uncertain,
                    "expired": expired, "rejected": rejected, "progress": progress,
                    "disposal": disposal})


def dependencies(machine, expected, authority):
    active, storage = machine.view(PROBE)
    return {"alive": active == expected, "storage": storage, "authority": authority}


def observe(machine, expected, authority, status, *, published, rejected, commitments, expiry, now):
    # This fixture has a single sender and no parallel dispatch. A native
    # effect without a service receipt must never count as queued work.
    signals = dependencies(machine, expected, authority)
    if not signals["alive"] or not signals["storage"]:
        unknown = dict.fromkeys((*COUNTERS, "progress"))
        return validate(unknown | signals | {"route": "unknown", "rejected": rejected,
                                             "disposal": "pending"})
    row = status()
    progress = number(row["receipts"])
    uncertain = number(commitments-progress)
    held = number(row["held"])
    queued = number(row["jobs"]-commitments-held)
    require(row["path"] in ("hub", "paused") and (published or row["path"] == "paused"))
    expired = int(bool(uncertain) and now >= number(expiry))
    return snapshot(published, row["path"] == "paused", queued, signals, held=held,
                    uncertain=uncertain, expired=expired, rejected=rejected, progress=progress)
