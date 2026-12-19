"""Two consecutive cohorts for preflight only. This protocol cannot issue day grants."""
from contextlib import ExitStack
import json
from pathlib import Path
import socket
import subprocess
import sys

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from persistent.qualification import (Challenge, Channels, Controller, Plan, PERIOD, SLOT,
                                      elapsed, observe, require, roles, utc_ms, valid_key)


PREFIX = b"openHealthHub/persistent/rehearsal-only/v1\0"
TICKS = 2*SLOT//PERIOD


def allowed(packet):
    tick, op = packet["tick"], packet["operation"]
    return (packet["slot"] == 0 and type(tick) is int and
            ((op == "open" and tick == 0) or (op == "pulse" and 0 <= tick < TICKS)
             or (op == "measure" and 0 < tick <= TICKS)))


class Probe(Challenge):
    def __init__(self, schedule, packet):
        require(schedule.attended != 0 and allowed(packet))
        super().__init__(schedule, packet)

    def message(self, role):
        require(role in roles(False))
        return PREFIX+role.encode()+b"\0"+self.body


def permit(role, message, scope):
    prefix = PREFIX+role.encode()+b"\0"
    require(role in roles(False) and message.startswith(prefix))
    data = json.loads(message[len(prefix):])
    packet = data["request"]
    require(data["attended"] is False and data["scope"] == scope and allowed(packet))
    return True


def respond(pipe, role, scope):
    from persistent.synthetic import Signer
    with ExitStack() as stack:
        holder = Signer(stack)
        pipe.settimeout(15)
        pipe.send(holder.public)
        samples = rows = 0
        opened = False
        while message := pipe.recv(8192):
            permit(role, message, scope)
            packet = json.loads(message.split(b"\0", 2)[2])["request"]
            require(packet["tick"] == samples)
            if packet["operation"] == "open":
                require(not opened and samples == 0)
                opened = True
            elif packet["operation"] == "pulse":
                require(opened and samples < TICKS)
                samples += 1
            else:
                require(opened and packet["interval"] == rows+1 and samples > rows*TICKS//2)
                rows += 1
            require(pipe.send(holder.sign(message)) == 64)
        require(opened and samples == TICKS and rows == 2)


class Drill(Controller):
    request = Probe

    def finish(self):
        duration = elapsed()-self.day.origin
        require(not self.failed and self.opened == 1 and self.day.intervals == 2
                and self.day.pulses == TICKS and self.day.attended == 0
                and 2*SLOT <= duration < 2*SLOT+PERIOD and self.stop.quiet())
        self.lease.close()
        self.day.fenced = True
        require(self.stop.close() is True)
        self.finished = True
        return {"qualification_seconds": 0, "duration_ms": duration, "samples": TICKS,
                    "peaks": self.peak, "workload": self.day.peaks, "refused": self.day.refusals}


def check(task, scope):
    from persistent.guardian import Guardian
    keys, streams, holders = {}, {}, []
    with ExitStack() as stack:
        for role in sorted(roles(False)):
            client, peer = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            streams[role] = stack.enter_context(client)
            client.settimeout(4)
            with peer:
                proc = stack.enter_context(subprocess.Popen(
                    [sys.executable, "-IB", str(Path(__file__).resolve()), str(peer.fileno()), role, scope],
                    pass_fds=(peer.fileno(),), stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
                holders.append(proc)
            keys[role] = client.recv(45)
            require(valid_key(keys[role]))
        require(len(set(keys.values())) == len(keys))
        channels = Channels(keys, streams)
        stack.callback(channels.close)
        with Guardian() as stop:
            fixture = Plan(scope, utc_ms(), 2, (keys,))
            result = observe(task, Drill(fixture, channels, stop), TICKS)
        channels.close()
        require(all(p.wait(timeout=6) == 0 for p in holders))
        return result


if __name__ == "__main__":
    try:
        with socket.socket(fileno=int(sys.argv[1])) as pipe:
            respond(pipe, *sys.argv[2:])
    except Exception:
        raise SystemExit(1) from None
