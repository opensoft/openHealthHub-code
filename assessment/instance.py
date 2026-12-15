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

ROOT = Path(__file__).resolve().parent
FIXTURE = str(ROOT / "fixture.php")
ARCHIVE = ROOT / "source.tgz"
sys.path.insert(0, str(ROOT))
import assess
import consent
import history


def require(ok, stage):
    if not ok:
        raise SystemExit(stage)


def run(*args, stage, data=None):
    proc = sp.run(args, input=data, capture_output=True, timeout=150)
    if stage == 35:
        consent.require(proc.returncode == 0, "control")
    if stage in (20, 30) and proc.returncode:
        if 21 <= proc.returncode <= 51 or 60 <= proc.returncode <= 72:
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

    def log_message(self, *args, **kwargs):
        # Request lines may contain patient references or authorization codes.
        return None

    def do_POST(self):
        if self.path not in consent.POST:
            self.send_error(404)
            return
        length = int(self.headers.get("Content-Length", "0"))
        if not 0 < length <= 65536:
            self.send_error(400)
            return
        body = self.rfile.read(length)
        if self.path == consent.BASE + "/registration" and consent.decode(body) != assess.registration():
            self.send_error(400)
            return
        self.forward(body)

    def do_GET(self):
        if not (self.path in consent.GET or self.path.startswith(consent.BASE + "/authorize?")
                or consent.allowed_read(self.path, self.server.paths)):
            self.send_error(404)
            return
        self.forward(None)

    def forward(self, body):
        headers = {"Host": "127.0.0.1:9443", "Accept": self.headers.get("Accept", "application/json")}
        if body:
            headers["Content-Type"] = self.headers["Content-Type"]
        if self.path.startswith(consent.BASE + "/") and "Cookie" in self.headers:
            headers["Cookie"] = self.headers["Cookie"]
        if consent.allowed_read(self.path, self.server.paths) and "Authorization" in self.headers:
            headers["Authorization"] = self.headers["Authorization"]
        with contextlib.closing(http.client.HTTPConnection("127.0.0.1", 9080, timeout=15)) as client:
            client.request(self.command, self.path, body=body, headers=headers)
            response = client.getresponse()
            try:
                data = consent.read_body(response)
            except (assess.Refused, OSError, http.client.HTTPException):
                # Do not turn an incomplete upstream response into a complete one.
                self.close_connection = True
                return
            self.send_response(response.status)
            for key, value in response.getheaders():
                if key.lower() in ("set-cookie", "location", "content-type"):
                    self.send_header(key, value)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)


def failure_reason(error):
    if isinstance(error, assess.Refused):
        if str(error) in ("reference", "binding", "patient-mismatch"):
            return "ambiguous"
        if str(error) != "transport":
            return "missing-control"
    return "transport"


def exercise(trust, people, paths):
    try:
        return authorized_histories(trust, people, paths)
    except (assess.Refused, OSError, http.client.HTTPException, sp.TimeoutExpired) as error:
        # No identity or measurements may survive a failed initial read.
        return {"stopped": "initial", "reason": failure_reason(error)}


def authorized_histories(trust, people, paths):
    send = consent.transport(trust, paths)
    status, body, _ = send("GET", consent.FHIR + "metadata")
    consent.require(status == 200 and consent.decode(body).get("resourceType") == "CapabilityStatement",
                    "discovery")
    status, body, _ = send("GET", consent.BASE + "/.well-known/openid-configuration")
    consent.require(status == 200 and assess.verified_issuer(consent.decode(body)), "issuer")
    observations = {"discovery": True, "issuer_verified": True,
                    "subjects": len({p["patient"] for p in people}),
                    "visits": len({p["visit"] for p in people})}
    for person in people:
        status, _, _ = send("GET", consent.FHIR + "Patient/" + person["patient"])
        consent.require(status in (401, 403), "ungranted")
    observations["denied_without_grant"] = True
    status, body, _ = send("POST", consent.BASE + "/registration", assess.registration())
    result = consent.decode(body)
    consent.require(assess.registration_result(status, result) == "registered", "registration")
    observations["registration"] = assess.registration_result(status, result)
    client = result["client_id"]
    # A refusal must produce no code before either positive exercise.
    denied = consent.authorize(trust, client, people[0], deny=True) is None
    consent.require(denied, "denial")
    readers = []
    for person in people:
        token = consent.authorize(trust, client, person)
        reader = consent.Reader(token, consent.transport(trust, consent.paths(person)),
                                encounter=person["visit"], assertion=person["assertion"])
        reader.read("Patient", person["patient"])
        reader.read("Encounter", person["visit"])
        readers.append(reader)
    consent.require(readers[0].token.bearer != readers[1].token.bearer, "repeat")
    assertions = len({r.assertion for r in readers})
    consent.require(assertions == 2, "assertions")

    return dict(observations, authorized_histories=len(readers), consent_denied=denied,
                consent="authorized", **controls(readers, apply, client))


def apply(action, data=None):
    result = run("php", FIXTURE, action, stage=35, data=data)
    consent.require(result == b"verified", "control")


def controls(readers, controller, client):
    # Preserve completed comparisons if a later observation is unavailable.
    observed = {}
    stage = "history"
    try:
        compared, rejected = history.exercise(readers, controller)
        observed.update(assertions=len(readers), compared=compared, rejected_bindings=rejected,
                        targets=len(readers) if compared["provenance"] == "constant" else 0)
        first, other = readers
        if compared["provenance"] == consent.Provenance.SCOPE_DENIED.value:
            observed.update(trial_refusals=first.provenance_refusals,
                            control_refusals=other.provenance_refusals)
        stage = "link"
        local = consent.Reader(other.token, other.transport, encounter=other.encounter)
        link_ms = local.measure_link_loss()
        other.read("Patient", other.token.subject)
        observed["link_ms"] = link_ms

        stage = "permission"
        started = time.monotonic_ns()
        first.read("Patient", first.token.subject)
        observed["baseline_ms"] = (time.monotonic_ns() - started) // 1_000_000
        try:
            controller("revoke", client.encode())
            started = time.monotonic_ns()
            decision = first.permission()
            elapsed = (time.monotonic_ns() - started) // 1_000_000
        finally:
            first.end()
        other.read("Patient", other.token.subject)
        observed.update(permission_ms=elapsed, decision=decision, unaffected=True)
    except (assess.Refused, OSError, http.client.HTTPException, sp.TimeoutExpired) as exc:
        reason = failure_reason(exc)
        if reason == "ambiguous":
            # Earlier observations cannot establish identity after a contradiction.
            return {"stopped": "identity", "reason": reason}
        observed.update(stopped=stage, reason=reason)
    return observed


class ObserverCheck:
    """Count observed operations only. This does not isolate OS identities."""
    stages = ("sign", "confirm", "correct", "withdraw", "revoke")

    def __init__(self, root):
        self.fixture = str(root / "fixture.php")
        self.private = (root / "data", root / "db.sock", root / "openemr-8.6.0",
                        root / "controller", root / "records")
        self.front = self.backend = self.steps = 0
        self.unexpected = False
        self.active = True

    def __call__(self, event, args):
        if not self.active:
            return
        if event == "socket.connect":
            if args[1] == ("127.0.0.1", 9443):
                self.front += 1
            elif args[1] == ("127.0.0.1", 9080):
                self.backend += 1
            else:
                self.unexpected = True
        elif event == "open" and isinstance(args[0], (str, bytes)):
            path = Path(os.path.abspath(os.fsdecode(args[0])))
            if any(path.is_relative_to(root) for root in self.private):
                self.unexpected = True
        elif event == "subprocess.Popen":
            if self.steps < len(self.stages) and tuple(args[1]) == ("php", self.fixture, self.stages[self.steps]):
                self.steps += 1
            else:
                self.unexpected = True

    def complete(self):
        return not self.unexpected and self.front > 0 and self.backend > 0 and self.steps == len(self.stages)


def checked_exercise(trust, people, paths):
    check = ObserverCheck(ROOT)
    sys.addaudithook(check)
    try:
        outcome = exercise(trust, people, paths)
    finally:
        check.active = False
    # Incomplete runs may lack later transitions. Never credit an unexpected operation.
    if check.unexpected or ("stopped" not in outcome and not check.complete()):
        return {"stopped": "initial", "reason": "missing-control"}
    return outcome


def discover(people):
    key, cert = str(ROOT / "key"), str(ROOT / "cert")
    run("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-x509", "-days", "1",
        "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
        "-keyout", key, "-out", cert, stage=40)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    trust = ssl.create_default_context(cafile=cert)
    with http.server.HTTPServer(("127.0.0.1", 9443), Front) as server:
        server.paths = set().union(*(consent.paths(person) for person in people))
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()

        try:
            return checked_exercise(trust, people, server.paths)
        finally:
            server.shutdown()


def prepare_storage(root):
    metadata = root.stat()
    require(metadata.st_uid == os.geteuid() and metadata.st_mode & 0o777 == 0o700, 10)
    (root / "php").mkdir(mode=0o700)
    (root / "sessions").mkdir(mode=0o700)
    (root / "php/socket.ini").write_text(
        f"session.save_path={root}/sessions\nmysqli.default_socket={root}/db.sock\n"
        f"pdo_mysql.default_socket={root}/db.sock\n"
        "memory_limit=1024M\nmax_execution_time=0\ndisplay_errors=Off\n")


def main():
    require(Path.cwd() == ROOT and ROOT.parent == Path("/tmp"), 10)
    prepare_storage(ROOT)
    os.environ.update(HOME=str(ROOT), PHP_INI_SCAN_DIR=f":{ROOT}/php")
    gate = Path("retention.py").read_text().replace('"/preflight.py"', repr(str(ROOT / "preflight.py")))
    run("python3", "-IB", "-c", gate, stage=10)
    require(hashlib.sha256(run("dpkg-query", "-W", stage=11)).hexdigest()
            == "eee48bc4c2b755788c933063d5b5b5cc5f4df2247f1f3d054609d11193aa1868", 11)
    with ARCHIVE.open("rb") as stream:
        require(hashlib.file_digest(stream, "sha256").hexdigest() == assess.RELEASE, 12)
    run("tar", "xzf", str(ARCHIVE), "--no-same-owner", stage=13)
    ARCHIVE.unlink()
    data_dir = f"--datadir={ROOT}/data"
    run("mariadb-install-db", "--no-defaults", data_dir,
        "--auth-root-authentication-method=socket", "--auth-root-socket-user=nobody",
        "--skip-test-db", stage=14)
    db = start("/usr/sbin/mariadbd", "--no-defaults", data_dir, "--skip-networking",
               f"--socket={ROOT}/db.sock", f"--pid-file={ROOT}/db.pid", "--innodb-buffer-pool-size=128M",
               "--innodb-flush-log-at-trx-commit=2")
    ready(db, lambda: Path("db.sock").exists(), 15)
    os.chdir("openemr-8.6.0")
    require(run("php", FIXTURE, "install", stage=20).endswith(b"installed"), 25)
    rows = run("php", FIXTURE, "patients", stage=30)
    people = json.loads(rows)
    consent.histories([(p["patient"], p["visit"]) for p in people])
    web = start("php", "-S", "127.0.0.1:9080", str(ROOT / "router.php"))

    def listening():
        with socket.create_connection(("127.0.0.1", 9080), 1):
            return True

    ready(web, listening, 32)
    outcome = discover(people)
    outcome['installed'] = True
    print(json.dumps(outcome))


if __name__ == "__main__":
    try:
        main()
    except (assess.Refused, OSError, http.client.HTTPException, sp.TimeoutExpired):
        raise SystemExit(90) from None
    except Exception:
        raise SystemExit(91) from None
