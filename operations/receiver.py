"""Independent receiver. No service connection, command channel or site key."""
import os
import select
import sys
import time

from telemetry import PERIOD, Receiver, encode, require


class LocalClock:
    @staticmethod
    def read():
        return time.monotonic_ns()//1_000_000

    def wait(self, due):
        data = bytearray()
        while (left := due-self.read()) > 0:
            if not select.select([0], [], [], left/1000)[0]:
                break
            part = os.read(0, 2049-len(data))
            if not part:
                data.clear()
                break
            data.extend(part)
            if data.endswith(b"\n") or len(data) >= 2049:
                break
        wait = due-self.read()
        if wait > 0:
            time.sleep(wait/1000)
        if data and data.endswith(b"\n") and len(data) <= 2049:
            try:
                return bytes.fromhex(data.decode("ascii").strip())
            except ValueError:
                return None
        return None


def sample(key, clock, emit, count):
    origin = clock.read()
    desk = Receiver(key, origin)
    for index in range(1, count+1):
        due = origin+index*PERIOD
        packet = clock.wait(due)
        now = clock.read()
        require(now >= due)
        if packet:
            # Signed slots are zero-based on the private channel.
            from telemetry import authenticate, sign
            data = authenticate(key, index-1, packet)
            packet = sign(key, index, data) if data is not None else None
        emit(desk.poll(now, packet))


def main():
    key = bytes.fromhex(sys.stdin.buffer.readline(66).decode("ascii").strip())
    print("listening", flush=True)
    sample(key, LocalClock(), lambda item: print(encode(item).decode(), flush=True), 5)
