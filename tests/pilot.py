"""Disposable mTLS peers and private adapter channel for the pilot."""
from hashlib import sha256
from http.client import HTTPResponse
import json
from pathlib import Path
import socket
import ssl
import subprocess
from tempfile import TemporaryDirectory
from threading import Thread
from uuid import uuid4

ROLES = ("publisher", "recipient", "worker", "operator", "approver", "editor", "auditor", "outsider")


def loopback(host):
    if host != "127.0.0.1":
        raise ValueError("external address")
    return host


def identities(root):
    def openssl(*args):
        subprocess.run(["openssl", *args], cwd=root, check=True, timeout=5,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def key(name):
        openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256",
                "-out", name+".key")

    key("ca")
    openssl("req", "-x509", "-new", "-key", "ca.key", "-days", "1", "-subj", "/CN=run",
            "-addext", "basicConstraints=critical,CA:TRUE", "-out", "ca.pem")
    openssl("x509", "-in", "ca.pem", "-outform", "DER", "-out", "ca.der")
    clients, pins = {}, []
    for i, role in enumerate(("server", *ROLES), 1):
        key(role)
        ext = ("extendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1" if role == "server"
               else "extendedKeyUsage=clientAuth")
        (root/"leaf.ext").write_text("basicConstraints=critical,CA:FALSE\n"+ext+"\n")
        openssl("req", "-new", "-key", role+".key", "-subj", "/CN="+role, "-out", "req")
        openssl("x509", "-req", "-in", "req", "-CA", "ca.pem", "-CAkey", "ca.key",
                "-days", "1", "-set_serial", str(i), "-extfile", "leaf.ext", "-out", role+".pem")
        if role == "server":
            openssl("x509", "-in", "server.pem", "-outform", "DER", "-out", "server.der")
            openssl("pkcs8", "-topk8", "-nocrypt", "-in", "server.key", "-outform", "DER",
                    "-out", "server.p8")
        else:
            ctx = ssl.create_default_context(cafile=str(root/"ca.pem"))
            ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            ctx.load_cert_chain(root/(role+".pem"), root/(role+".key"))
            clients[role] = ctx
            der = ssl.PEM_cert_to_DER_cert((root/(role+".pem")).read_text())
            pins.append(list(sha256(der).digest()))
        (root/(role+".key")).unlink()
    (root/"ca.key").unlink()
    clients[None] = ssl.create_default_context(cafile=str(root/"ca.pem"))
    return clients, pins[:-1]


class Pilot:
    def __init__(self, adapter):
        self.adapter = adapter
        self.proc = self.thread = None

    def __enter__(self):
        self.temp = TemporaryDirectory(dir="/tmp")
        root = Path(self.temp.name)
        try:
            self.clients, leaves = identities(root)
            self.proc = subprocess.Popen(["/suite/exchange"], cwd=root, stdin=subprocess.PIPE,
                                         stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            self.write(dict(binding=self.adapter.binding, leaves=leaves[:5],
                            actors=[str(uuid4()) for _ in range(3)],
                            probe=[str(uuid4()) for _ in range(4)]))
            hello = json.loads(self.proc.stdout.readline())
            self.port = hello["port"]
            self.control_port = hello.get("control_port", self.port)
            for role in ROLES[:5]:
                with self.socket(role) as peer:
                    if peer.recv(1):
                        raise ValueError("unexpected bootstrap data")
            self.thread = Thread(target=self.serve, daemon=True)
            self.thread.start()
            return self
        except BaseException:
            self.stop()
            raise

    def write(self, answer):
        self.proc.stdin.write(json.dumps(answer, allow_nan=False).encode()+b"\n")
        self.proc.stdin.flush()

    def serve(self):
        for row in self.proc.stdout:
            try:
                result = self.adapter.call(**json.loads(row))
            except Exception:
                result = None
            try:
                self.write(result)
            except (BrokenPipeError, ValueError):
                return

    def socket(self, role, port=None):
        host = loopback("127.0.0.1")
        sock = socket.create_connection((host, port or self.port), timeout=5)
        return self.clients[role].wrap_socket(sock, server_hostname=host)

    def api(self, role, path, body=None, extra=b""):
        port = self.control_port if path == "/management/v1/control" else self.port
        method = "GET" if body is None else "POST"
        data = b"" if body is None else body if isinstance(body, bytes) else json.dumps(body).encode()
        header = (f"{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                  f"Content-Type: application/json\r\nContent-Length: {len(data)}\r\n").encode()
        with self.socket(role, port) as channel:
            channel.sendall(header + (extra+b"\r\n" if extra else b"") + b"\r\n" + data)
            with HTTPResponse(channel) as response:
                response.begin()
                if response.getheader("Cache-Control") != "no-store":
                    raise ValueError("unsafe cache policy")
                payload = response.read()
                return response.status, json.loads(payload) if payload else None

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            self.proc.wait(timeout=5)
        if self.thread:
            self.thread.join(timeout=5)
        if self.proc:
            # A retired adapter may have left a buffered reply for the dead child.
            try:
                self.proc.stdin.close()
            except BrokenPipeError:
                if self.proc.poll() is None:
                    raise
            self.proc.stdout.close()
        self.temp.cleanup()

    def __exit__(self, *_):
        self.stop()
