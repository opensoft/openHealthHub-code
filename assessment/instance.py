"""Runs as nobody in a time-bounded networkless container. Emit counts only."""
import contextlib
import hashlib
import http.client
import http.server
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess as sp
import sys
import threading
import time
from urllib.parse import urlencode, urlsplit

sys.path.insert(0, "/tmp")
import assess


def require(ok, stage):
    if not ok:
        raise SystemExit(stage)


def run(*args, stage):
    proc = sp.run(args, capture_output=True, timeout=150)
    if stage in (20, 30) and proc.returncode:
        if 21 <= proc.returncode <= 24 or 60 <= proc.returncode <= 72:
            raise SystemExit(proc.returncode)
        for index, phrase in enumerate((b"Fatal error", b"Parse error", b"Permission denied",
                                        b"No such file", b"Access denied")):
            if phrase in proc.stderr:
                raise SystemExit(80 + index)
    require(proc.returncode == 0, stage)
    return proc.stdout


def start(*args):
    return sp.Popen(args, stdin=sp.DEVNULL, stdout=sp.DEVNULL, stderr=sp.DEVNULL)


def ready(process, check, stage):
    for _ in range(200):
        require(process.poll() is None, stage)
        try:
            if check():
                return
        except OSError:
            pass
        time.sleep(.1)
    raise SystemExit(stage)


class Front(http.server.BaseHTTPRequestHandler):
    """Loopback TLS termination. No forwarding of arbitrary hosts or paths."""
    def log_message(self, *args):
        pass

    def do_POST(self):
        if self.path != "/oauth2/default/registration":
            self.send_error(404)
            return
        body = self.rfile.read(int(self.headers["Content-Length"]))
        if json.loads(body) != assess.registration():
            self.send_error(400)
            return
        self.forward(body)

    def do_GET(self):
        if urlsplit(self.path).path not in ("/apis/default/fhir/metadata", self.server.patient_path,
                                           "/oauth2/default/.well-known/openid-configuration",
                                           "/oauth2/default/authorize"):
            self.send_error(404)
            return
        self.forward(None)

    def forward(self, body):
        with contextlib.closing(http.client.HTTPConnection("127.0.0.1", 9080, timeout=15)) as client:
            headers = {"Host": "127.0.0.1:9443", "Accept": assess.accept(self.path)}
            if body:
                headers["Content-Type"] = "application/json"
            client.request(self.command, self.path, body=body, headers=headers)
            response = client.getresponse()
            data = response.read(2_000_000)
            self.send_response(response.status)
            if response.getheader("Location"):
                self.send_header("Location", response.getheader("Location"))
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)


def discover(patient):
    run("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-x509", "-days", "1",
        "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
        "-keyout", "/tmp/key", "-out", "/tmp/cert", stage=40)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain("/tmp/cert", "/tmp/key")
    trust = ssl.create_default_context(cafile="/tmp/cert")
    with http.server.HTTPServer(("127.0.0.1", 9443), Front) as server:
        server.patient_path = "/apis/default/fhir/Patient/" + patient
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()

        def get(path):
            connection = http.client.HTTPSConnection("127.0.0.1", 9443, context=trust, timeout=20)
            with contextlib.closing(connection):
                connection.request("GET", path)
                response = connection.getresponse()
                return response.status, response.read(2_000_000), response.getheader("Location", "")

        code, body, _ = get("/apis/default/fhir/metadata")
        require(code == 200, {400: 41, 401: 42, 403: 43, 404: 44, 500: 45}.get(code, 46))
        require(json.loads(body).get("resourceType") == "CapabilityStatement", 47)
        code, _, _ = get("/apis/default/fhir/Patient/" + patient)
        status, configuration, _ = get("/oauth2/default/.well-known/openid-configuration")
        metadata = json.loads(configuration) if status == 200 else {}
        verified = assess.verified_issuer(metadata)
        if not verified:
            server.shutdown()
            return code in (401, 403), "unavailable", False, "issuer-mismatch", 0
        with contextlib.closing(http.client.HTTPSConnection("127.0.0.1", 9443,
                                                          context=trust, timeout=20)) as client:
            client.request("POST", "/oauth2/default/registration", json.dumps(assess.registration()),
                           headers={"Content-Type": "application/json"})
            reply = client.getresponse()
            try:
                result = json.loads(reply.read(65536))
            except ValueError:
                result = {}
            registration = assess.registration_result(reply.status, result)
        consent = "unavailable"
        status = 0
        if registration == "registered":
            request, _ = assess.consent_request(result["client_id"])
            status, data, location = get("/oauth2/default/authorize?" + urlencode(request))
            if status == 200 and any(tag in data.lower() for tag in (b"<form", b"login", b"sign in")):
                consent = "interaction-required"
            elif 300 <= status < 400:
                consent = assess.login_redirect(status, location)
            elif 400 <= status < 500:
                consent = "rejected"
        server.shutdown()
        return code in (401, 403), registration, verified, consent, status


def main():
    os.environ.update(HOME="/tmp", PHP_INI_SCAN_DIR=":/tmp/php")
    gate = Path("retention.py").read_text().replace('"/preflight.py"', '"/tmp/preflight.py"')
    run("python3", "-IB", "-c", gate, stage=10)
    require(hashlib.sha256(run("dpkg-query", "-W", stage=11)).hexdigest()
            == "eee48bc4c2b755788c933063d5b5b5cc5f4df2247f1f3d054609d11193aa1868", 11)
    with open("source.tgz", "rb") as stream:
        require(hashlib.file_digest(stream, "sha256").hexdigest() == assess.RELEASE, 12)
    run("tar", "xzf", "source.tgz", "--no-same-owner", stage=13)
    Path("source.tgz").unlink()
    Path("php").mkdir()
    Path("sessions").mkdir(mode=0o700)
    Path("php/socket.ini").write_text("session.save_path=/tmp/sessions\nmysqli.default_socket=/tmp/db.sock\n"
                                      "pdo_mysql.default_socket=/tmp/db.sock\n"
                                      "memory_limit=1024M\nmax_execution_time=0\ndisplay_errors=Off\n")
    run("mariadb-install-db", "--no-defaults", "--datadir=/tmp/data",
        "--auth-root-authentication-method=socket", "--auth-root-socket-user=nobody",
        "--skip-test-db", stage=14)
    db = start("/usr/sbin/mariadbd", "--no-defaults", "--datadir=/tmp/data", "--skip-networking",
               "--socket=/tmp/db.sock", "--pid-file=/tmp/db.pid", "--innodb-buffer-pool-size=128M", "--innodb-flush-log-at-trx-commit=2")
    ready(db, lambda: Path("db.sock").exists(), 15)
    os.chdir("openemr-8.6.0")
    require(run("php", "/tmp/fixture.php", "install", stage=20).endswith(b"installed"), 25)
    rows = run("php", "/tmp/fixture.php", "patients", stage=30)
    subjects, visits = json.loads(rows)
    require(visits == 2 and len(set(subjects)) == 2 and all(assess.valid(u) for u in subjects), 31)
    web = start("php", "-S", "127.0.0.1:9080", "/tmp/router.php")
    def listening():
        with socket.create_connection(("127.0.0.1", 9080), 1):
            return True

    ready(web, listening, 32)
    denied, registration, issuer_verified, consent, consent_http = discover(subjects[0])
    print(json.dumps(dict(installed=True, subjects=2, visits=2, discovery=True,
                          denied_without_grant=denied, registration=registration,
                          issuer_verified=issuer_verified, consent=consent, consent_http=consent_http)))


if __name__ == "__main__":
    main()
