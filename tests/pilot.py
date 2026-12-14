"""Disposable mTLS peers and private adapter channel for the pilot."""
from datetime import datetime, timedelta, timezone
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

    # Use the Rust fixture's short validity window for the entire synthetic
    # chain. A small clock correction during issuance cannot put a fresh leaf
    # in the future. The runtime's monotonic lifetime remains authoritative.
    now = datetime.now(timezone.utc)
    start = (now - timedelta(minutes=1)).strftime("%Y%m%d%H%M%SZ")
    end = (now + timedelta(minutes=5)).strftime("%Y%m%d%H%M%SZ")
    (root/"index").touch()
    (root/"serial").write_text("01\n")
    (root/"fixture.cnf").write_text(
        "[ca]\ndefault_ca=fixture\n[fixture]\ndatabase=index\nserial=serial\n"
        "new_certs_dir=.\ncertificate=ca.pem\nprivate_key=ca.key\n"
        "default_md=sha256\npolicy=subject\n[subject]\ncommonName=supplied\n")

    def issue(name, extensions):
        key(name)
        (root/"leaf.ext").write_text(extensions + "\n")
        openssl("req", "-new", "-key", name+".key", "-subj", "/CN="+name, "-out", "req")
        mode = ["-selfsign"] if name == "ca" else []
        openssl("ca", "-config", "fixture.cnf", "-batch", "-notext", *mode,
                "-startdate", start, "-enddate", end, "-extfile", "leaf.ext",
                "-in", "req", "-out", name+".pem")

    issue("ca", "basicConstraints=critical,CA:TRUE")
    openssl("x509", "-in", "ca.pem", "-outform", "DER", "-out", "ca.der")
    clients, pins = {}, []
    for role in ("server", *ROLES):
        ext = ("extendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1" if role == "server"
               else "extendedKeyUsage=clientAuth")
        issue(role, "basicConstraints=critical,CA:FALSE\n"+ext)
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
        self.autopublish = True
        self.adapter = adapter
        self.proc = self.thread = None

    def __enter__(self):
        self.temp = TemporaryDirectory(dir="/tmp")
        root = Path(self.temp.name)
        try:
            self.clients, leaves = identities(root)
            self.proc = subprocess.Popen(["/suite/exchange"], cwd=root, stdin=subprocess.PIPE,
                                         stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            self.write(dict(binding=self.adapter.binding, leaves=leaves,
                            operator_lifetime=getattr(self, "operator_lifetime", 240),
                            actors=[str(uuid4()) for _ in range(3)],
                            probe=[str(uuid4()) for _ in range(4)]))
            hello = json.loads(self.proc.stdout.readline())
            self.port = hello["port"]
            self.control_port = hello["control_port"]
            for role in ROLES[:-1]:
                with self.socket(role) as peer:
                    if peer.recv(1):
                        raise ValueError("unexpected bootstrap data")
            if self.autopublish:
                self.approve_fixture()
            self.thread = Thread(target=self.serve, daemon=True)
            self.thread.start()
            return self
        except BaseException:
            self.stop()
            raise

    def approve_fixture(self):
        # Existing 004 fixtures exercise the same decisions as an explicit management client.
        binding = self.adapter.binding
        previous = dict(revision=0)
        for role, op in (("editor", "draft"), ("publisher", "grant"),
                         ("recipient", "grant"), ("approver", "publish")):
            body = dict(operation=op, tenant_id=binding["tenant_id"],
                        route_id=binding["route_id"], revision=previous["revision"])
            if op != "draft":
                body["digest"] = previous["digest"]
            status, previous = self.api(role, "/management/v1/control", body)
            if status != 200:
                raise ValueError("fixture approval denied")
        if previous["state"] != "active":
            raise ValueError("inactive fixture")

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
