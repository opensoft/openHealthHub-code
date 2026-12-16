"""Trusted synthetic provisioner. Only the fixed control transport holds TLS authority."""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import re
import socket
import ssl
import subprocess
import sys
import threading
import time

from client import LIMIT, read, send

HERE = Path(__file__).resolve().parent
HOST = "127.0.0.1"
ROLES = {"source": "publisher", "destination": "recipient"}
MAX = 4096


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


class Provision:
    """Construct once in the trusted fixture before handing out terminal streams."""
    def __init__(self, pilot, tenant, route):
        for alias in (tenant, route):
            if not re.fullmatch("[A-Za-z][A-Za-z0-9-]{0,23}", alias):
                raise ValueError("alias")
        self.pilot = pilot
        self.scope = {k: pilot.adapter.binding[k] for k in ("tenant_id", "route_id")}
        self.contexts = {side: pilot.clients[role] for side, role in ROLES.items()}
        if len(set(self.contexts.values())) != 2:
            raise ValueError("shared peer")
        self.port = pilot.control_port
        self.title = f"Tenant {tenant} Route {route}"
        self.expires = time.monotonic() + LIMIT
        self.active = ExitStack()
        self.closed = False

    def live(self, side):
        p = self.pilot
        return (not self.closed and time.monotonic() < self.expires and side in ROLES
                and p.control_port == self.port and p.proc.poll() is None
                and p.clients.get(ROLES[side]) is self.contexts[side]
                and all(p.adapter.binding.get(k) == v for k, v in self.scope.items()))

    def launch(self, side):
        if not self.live(side):
            raise ValueError("unavailable")
        terminal = Terminal(self, side)
        self.active.callback(terminal.close)
        return terminal

    def close(self):
        self.closed = True
        self.active.close()


class Control:
    def __init__(self, provision, side):
        self.owner = provision
        self.side = side
        self.snapshot = None

    def request(self, action, **fields):
        p = self.owner
        end = min(p.expires, time.monotonic()+5)
        command = dict(p.scope, operation=action, **fields)
        return exchange(p.contexts[self.side], p.port, command, end)

    def commit(self, action, previous):
        if not previous or previous["state"] == "disabled":
            return b"refused"
        if previous[self.side] == (action == "grant"):
            return b"refused"
        try:
            return self.result(action, previous)
        except (ValueError, OSError, RecursionError):
            return b"unknown. Review again."

    def result(self, action, previous):
        status, body = self.request(action, revision=previous["revision"], digest=previous["digest"])
        if status in (401, 404, 409, 422) and body == b"":
            return b"refused. Review again."
        if status != 200 or not self.owner.live(self.side):
            return b"unknown. Review again."
        expected = dict(previous, revision=previous["revision"]+1)
        expected[self.side] = action == "grant"
        if action == "revoke" and previous["state"] == "active":
            expected["state"] = "paused"
        if policy(body) != expected:
            return b"unknown. Review again."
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
                self.snapshot = policy(body)
                return json.dumps(self.snapshot).encode()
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


def child(name, handles, initial, stack):
    args = [sys.executable, "-IBu", str(HERE / name), *map(str, handles)]
    proc = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, pass_fds=handles, env={}, bufsize=0)
    stack.callback(stop, proc)
    send(proc.stdin.fileno(), initial)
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


class Terminal:
    """The trusted launcher retains process handles. The keyboard process receives one channel."""
    def __init__(self, provision, side):
        self.lock = threading.Lock()
        tag = os.urandom(24).hex().encode()
        server, gateway = socket.socketpair(type=socket.SOCK_SEQPACKET)
        front, back = socket.socketpair(type=socket.SOCK_SEQPACKET)
        ctrl = Control(provision, side)
        thread = threading.Thread(target=ctrl.serve, args=(server, tag), daemon=True)
        thread.start()
        with front, back, gateway, ExitStack() as stack:
            stack.callback(thread.join, 6)
            initial = tag + b"\n"
            details = initial + f"{provision.title} {side}\n".encode()
            adapter = child("session.py", (back.fileno(), gateway.fileno()), details, stack)
            self.process = child("client.py", (front.fileno(),), initial, stack)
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
            if "\n" in command or len(command) > 512:
                command = "invalid"
            send(self.process.stdin.fileno(), command.encode()+b"\n")
            return self.answer()

    def close(self):
        self.stack.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()
