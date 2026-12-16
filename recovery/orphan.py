"""Kill the disposable recovery supervisor while the watchdog still owns the run."""
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

from probe import DATA, PRIVATE, Service, database, new_route, check


def abandon():
    subprocess.run([sys.executable, "-IB", "/retention.py"], check=True, stdout=subprocess.DEVNULL)
    database()
    parent = PRIVATE
    ready = parent / "ready"
    child = os.fork()
    if child == 0:
        try:
            service = Service(new_route())
            service.provision()
            service.activate()
            service.ok("operator", "backup")
            service.ok("operator", "restore")
            check(service.status()["path"] == "paused")
            ready.write_text(str(Path.cwd()))
            signal.pause()
        finally:
            os._exit(1)
    limit = time.monotonic()+10
    while not ready.exists() or not ready.read_text():
        check(time.monotonic() < limit)
        time.sleep(.03)
    os.kill(child, signal.SIGKILL)
    check(os.waitstatus_to_exitcode(os.waitpid(child, 0)[1]) == -signal.SIGKILL)
    working = Path(ready.read_text())
    check(working.resolve() == working and working.parent == PRIVATE)
    check((working / "checkpoint").read_bytes() == (working / "restored").read_bytes())
    check((working / "witness").stat().st_size > 0)
    check((DATA / "PG_VERSION").is_file())
    print(json.dumps({"abandoned": True}), flush=True)
    time.sleep(50)
    raise SystemExit("recovery watchdog absent")


if __name__ == "__main__":
    abandon()
