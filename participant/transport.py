"""Trusted synthetic provisioner. Only the fixed control transport holds TLS authority."""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import threading
from types import MappingProxyType
import time

from client import LIMIT, read, send
from pilot import Pilot

HERE = Path(__file__).resolve().parent
HOST = "127.0.0.1"
ROLES = {"source": "publisher", "destination": "recipient"}
MAX = 4096
UNKNOWN = b"unknown. Review again."
URGENT = " For an urgent pause contact the independent operator."


def remaining(end):
    seconds = end - time.monotonic()
    if seconds <= 0:
        raise TimeoutError
    return seconds


def receive(peer, end):
    raw = bytearray()
    while len(raw) <= MAX:
        peer.settimeout(remaining(end))
        chunk = peer.recv(MAX + 1 - len(raw))
        if not chunk:
            remaining(end)
            return bytes(raw)
        raw.extend(chunk)
    raise ValueError("oversized reply")


def parse(raw):
    header, sep, body = raw.partition(b"\r\n\r\n")
    first, _, fields = header.partition(b"\r\n")
    expected = (b"Cache-Control: no-store\r\nConnection: close\r\n"
                b"Content-Type: application/json\r\nContent-Length: " + str(len(body)).encode())
    statuses = {b"HTTP/1.1 200 OK": 200, b"HTTP/1.1 401 Unauthorized": 401,
                b"HTTP/1.1 404 Not Found": 404, b"HTTP/1.1 409 Conflict": 409,
                b"HTTP/1.1 422 Unprocessable Content": 422,
                b"HTTP/1.1 503 Service Unavailable": 503}
    if len(raw) > MAX or not sep or fields != expected or first not in statuses:
        raise ValueError("invalid envelope")
    return statuses[first], body


def exchange(context, port, command, end):
    body = json.dumps(command, separators=(",", ":")).encode()
    request = (f"POST /management/v1/control HTTP/1.1\r\nHost: {HOST}:{port}\r\n"
               f"Content-Type: application/json\r\nContent-Length: {len(body)}\r\n"
               "Connection: close\r\n\r\n").encode() + body
    with socket.socket() as raw:
        raw.settimeout(remaining(end))
        raw.connect((HOST, port))
        raw.settimeout(remaining(end))
        with context.wrap_socket(raw, server_hostname=HOST) as peer:
            peer.settimeout(remaining(end))
            peer.sendall(request)
            return parse(receive(peer, end))


def unique(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate response")
    return fields


def policy(body):
    if len(body) > MAX:
        raise ValueError("frame")
    value = json.loads(body.decode("ascii"), object_pairs_hook=unique)
    if type(value) is not dict or set(value) != {"state", "revision", "source", "destination", "digest"}:
        raise ValueError("shape")
    number, digest, state = value["revision"], value["digest"], value["state"]
    bits = (value["source"], value["destination"])
    if type(number) is not int or not 0 <= number < 2**64 or not all(type(b) is bool for b in bits):
        raise ValueError("values")
    if state == "disabled":
        valid = number == 0 and digest == "" and not any(bits)
    else:
        valid = (state in ("draft", "paused", "active") and number > 0 and type(digest) is str
                 and re.fullmatch("[a-f0-9]{64}", digest) and (state != "active" or all(bits)))
    if not valid:
        raise ValueError("invalid policy")
    return value


class Bootstrap:
    """Seal the authenticated pilot before its mutable test controls become available."""
    def __init__(self, pilot):
        self.peers = MappingProxyType(dict(pilot.clients))
        self.binding = MappingProxyType(dict(pilot.adapter.binding))
        self.port, self.service = pilot.control_port, pilot.proc
        self.expires = time.monotonic() + LIMIT

    def matches(self, pilot):
        return (pilot.proc is self.service and pilot.control_port == self.port
                and pilot.adapter.binding == self.binding and pilot.clients == self.peers
                and self.service.poll() is None)


class AssignedPilot(Pilot):
    """Trusted synthetic bootstrap. No externally supplied service addresses."""
    def __enter__(self):
        super().__enter__()
        try:
            self.participant_origin = Bootstrap(self)
            return self
        except BaseException:
            self.stop()
            raise


class Provision:
    """Construct once in the trusted fixture before handing out terminal streams."""
    def __init__(self, pilot, tenant, route):
        for alias in (tenant, route):
            if not re.fullmatch("[A-Za-z][A-Za-z0-9-]{0,23}", alias):
                raise ValueError("alias")
        self.pilot = pilot
        origin = getattr(pilot, "participant_origin", None)
        if not isinstance(origin, Bootstrap) or not origin.matches(pilot):
            raise ValueError("unverified assignment")
        self.origin = origin
        self.scope = MappingProxyType({k: origin.binding[k] for k in ("tenant_id", "route_id")})
        self.contexts = MappingProxyType({side: origin.peers[role] for side, role in ROLES.items()})
        self.port = origin.port
        self.title = f"Tenant {tenant} Route {route}"
        self.expires = origin.expires
        self.lock = threading.Lock()
        self.active = set()
        self.closed = False

    def live(self, side):
        return (not self.closed and time.monotonic() < min(self.expires, self.origin.expires)
                and side in ROLES and self.pilot.participant_origin is self.origin
                and self.port == self.origin.port and self.origin.matches(self.pilot)
                and self.origin.peers[ROLES[side]] is self.contexts[side])

    def launch(self, side):
        if not self.live(side):
            raise ValueError("unavailable")
        terminal = Terminal(self, side)
        with self.lock:
            if self.live(side):
                self.active.add(terminal)
                return terminal
        terminal.close()
        raise ValueError("retired during launch")

    def release(self, terminal):
        with self.lock:
            self.active.discard(terminal)

    def close(self):
        with self.lock:
            self.closed = True
            live = tuple(self.active)
        with ExitStack() as closing:
            for terminal in live:
                closing.callback(terminal.close)


class Control:
    def __init__(self, provision, side):
        self.owner = provision
        self.side = side
        self.snapshot = self.observed = None

    def request(self, action, **fields):
        p = self.owner
        end = min(p.expires, time.monotonic()+5)
        command = dict(p.scope, operation=action, **fields)
        result = exchange(p.contexts[self.side], p.port, command, end)
        remaining(end)
        return result

    def commit(self, action, previous):
        if not previous or previous["state"] == "disabled":
            return b"refused"
        if previous[self.side] == (action == "grant"):
            return b"refused"
        try:
            return self.result(action, previous)
        except (ValueError, OSError, RecursionError):
            return UNKNOWN

    def result(self, action, previous):
        status, body = self.request(action, revision=previous["revision"], digest=previous["digest"])
        if status in (401, 404, 409, 422, 503) and body == b"":
            return b"refused. Review again."
        if status != 200 or not self.owner.live(self.side):
            return UNKNOWN
        expected = dict(previous, revision=previous["revision"]+1)
        expected[self.side] = action == "grant"
        if action == "revoke" and previous["state"] == "active":
            expected["state"] = "paused"
        if policy(body) != expected:
            return UNKNOWN
        self.observed = expected
        return b"confirmed " + action.encode("ascii")

    def handle(self, packet):
        previous, self.snapshot = self.snapshot, None
        if not self.owner.live(self.side):
            return b"expired"
        if packet in (b"grant", b"revoke"):
            return self.commit(packet.decode("ascii"), previous)
        if packet != b"review":
            return b"refused"
        try:
            status, body = self.request("review")
            if status == 200 and self.owner.live(self.side):
                current = policy(body)
                if self.observed and current != self.observed:
                    if current["revision"] <= self.observed["revision"]:
                        return b"unavailable"
                self.snapshot = self.observed = current
                return json.dumps(current).encode()
        except (ValueError, OSError, RecursionError):
            pass
        return b"unavailable"

    def serve(self, channel, tag):
        with channel:
            fd = channel.fileno()
            try:
                send(fd, tag)
                while True:
                    packet = read(fd, self.owner.expires, 64)
                    send(fd, self.handle(packet))
            except (EOFError, OSError):
                return


def child(name, sockets, initial, stack):
    handles = tuple(sock.fileno() for sock in sockets)
    header = b"".join(fd.to_bytes(4, "big", signed=True) for fd in handles)
    args = [sys.executable, "-IBu", str(HERE / name)]
    proc = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, pass_fds=handles, env={}, bufsize=0)
    stack.callback(stop, proc)
    send(proc.stdin.fileno(), header + initial)
    return proc


def stop(proc):
    proc.stdin.close()
    try:
        proc.wait(timeout=1)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=2)
    finally:
        proc.stdout.close()
        with proc.stderr:
            if proc.stderr.read(1):
                raise RuntimeError("participant diagnostics")


class Terminal:
    """The trusted launcher retains process handles. The keyboard process receives one channel."""
    def __init__(self, provision, side):
        self.owner = provision
        self.lock = threading.RLock()
        tag = os.urandom(24).hex().encode()
        server, gateway = socket.socketpair(type=socket.SOCK_SEQPACKET)
        front, back = socket.socketpair(type=socket.SOCK_SEQPACKET)
        ctrl = Control(provision, side)
        thread = threading.Thread(target=ctrl.serve, args=(server, tag), daemon=True)
        thread.start()
        with ExitStack() as stack, front, back, gateway:
            stack.callback(thread.join, 6)
            initial = tag + b"\n"
            details = initial + f"{provision.title} {side}\n".encode()
            adapter = child("session.py", (back, gateway), details, stack)
            self.process = child("client.py", (front,), initial, stack)
            self.processes = (self.process, adapter)
            if not self.answer().startswith("Ready."):
                raise ValueError("binding")
            self.stack = stack.pop_all()

    def answer(self):
        frame = read(self.process.stdout.fileno(), time.monotonic()+9)
        if frame.count(b"\n") != 1 or not frame.endswith(b"\n"):
            raise ValueError("terminal frame")
        return frame[:-1].decode("ascii")

    def ask(self, command):
        with self.lock:
            if time.monotonic() >= min(self.owner.expires, self.owner.origin.expires):
                return self.retire("expired.")
            if not isinstance(command, str) or not command.isascii() or "\n" in command or len(command) > 64:
                command = "invalid"
            if command == "quit":
                self.close()
                return "Session closed."
            try:
                send(self.process.stdin.fileno(), command.encode()+b"\n")
                return self.answer()
            except (EOFError, OSError, ValueError):
                return self.retire("Outcome unknown. Start a fresh review.")

    def retire(self, outcome):
        try:
            self.close()
        except (OSError, RuntimeError, subprocess.SubprocessError):
            # Fail qualification separately. Preserve the decision status and discard raw errors.
            print("Participant cleanup unverified.", file=sys.stderr, flush=True)
        return outcome + URGENT

    def close(self):
        with self.lock:
            self.owner.release(self)
            self.stack.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()
