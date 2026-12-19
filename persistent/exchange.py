"""Trusted synthetic controller for the private persistent writer and peer pipes.

Only the installation harness owns these capabilities. No listener, arbitrary
location, receipt lookup, implicit grant or API for externally supplied frames.
"""
from hashlib import sha256
import json
import os
from pathlib import Path
import secrets
from threading import RLock
import select
import subprocess
import time

from distribution import seal
from persistent import profile
from persistent.custody import ExternalStop, clock_ns, valid_key


def canonical(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def digest(data):
    return sha256(canonical(data)).hexdigest()


def now():
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME) // 1_000_000


def require(condition):
    if not condition:
        raise ValueError("held")


ACCEPTED = b"openHealthHub/persistent/accepted/v1\0"
RECOVERY = b"openHealthHub/persistent/recovery/v1\0"
WRITER = Path("/run/openhealthhub/persistent")
ENROLL = b"openHealthHub/persistent/enrollment/v1\0"


def controls():
    root = Path(__file__).resolve().parents[1]
    return {name: (root / path).read_bytes() for name, path in {
        "Cargo.lock": "durable-delivery/Cargo.lock",
        "upstreams.lock.json": "../spec/contracts/upstreams.lock.json",
        "openchart-mapping.json": "../spec/contracts/v1/openchart-mapping.json",
        "profile.py": "persistent/profile.py", "custody.py": "persistent/custody.py",
        "operator.md": "persistent/operator.md", "seal.py": "distribution/seal.py",
    }.items()}


def enrollment_message(scope, binding, decision, target):
    return ENROLL + canonical({
        "scope": scope, "binding": binding, "decision": decision.hex(), "target": target,
        "writer": sha256(WRITER.read_bytes()).hexdigest(),
        "controller": sha256(Path(__file__).read_bytes()).hexdigest()})


def verify_enrollment(enrollment, authority, binding, decision, installer):
    require(enrollment is not None and valid_key(decision))
    inputs, proof, target = enrollment
    require(profile.snapshot(inputs["observe"]) == target)
    message = enrollment_message(authority.scope, binding, decision, target)
    require(seal.authentic(authority.release, proof, message))
    disabled = profile.start(**inputs, members=controls(), authority=authority,
                             installer=installer)
    require(disabled.digest == authority.scope and profile.snapshot(inputs["observe"]) == target)
    require(message == enrollment_message(authority.scope, binding, decision, target))


def ready(fd, writing, deadline):
    remaining = deadline - now()
    if remaining > 0:
        reading, writable, _ = select.select([] if writing else [fd], [fd] if writing else [],
                                           [], remaining / 1000)
        if (reading or writable) and now() < deadline:
            return
    raise TimeoutError("held")


def read_frame(fd, deadline):
    os.set_blocking(fd, False)
    data = bytearray()
    while len(data) < 8192:
        ready(fd, False, deadline)
        try:
            chunk = os.read(fd, 8192-len(data))
        except BlockingIOError:
            continue
        require(chunk)
        data.extend(chunk)
        if b"\n" in chunk:
            require(data.count(b"\n") == 1 and data.endswith(b"\n"))
            return json.loads(data)
    raise ValueError("held")


def write_frame(fd, data, deadline):
    os.set_blocking(fd, False)
    view = memoryview(data)
    while view:
        ready(fd, True, deadline)
        try:
            count = os.write(fd, view)
        except BlockingIOError:
            continue
        require(count > 0)
        view = view[count:]


def cold_copy():
    """Take a physical copy of this stopped synthetic cluster in its private tmpfs."""
    import probe
    import shutil
    import tempfile
    source = probe.DATA
    root = WRITER.parent
    require(source == root / "pg" and source.resolve() == source)
    probe.pg("stop")
    try:
        require(not any(p.is_symlink() for p in source.rglob("*")))
        folder = Path(tempfile.mkdtemp(dir=root)) / "restored"
        shutil.copytree(source, folder)
        probe.DATA = folder
    finally:
        probe.pg("start")


class Session:
    """Own one private pipe. A restart never creates a new installation."""
    domain = b"openHealthHub/persistent/writer/v1\0"
    duties = {"worker": "deliver", "source": "source-grant", "destination": "destination-grant",
              "operator": "pause", "approver": "publish", "observer": "observe", "fence": "fence"}
    votes = ("source", "destination", "operator", "approver", "observer")

    def __init__(self, folder, binding, authority, signers, *, enrollment=None,
                 decision=None, decide=None, observe=None):
        self.observe = observe
        require(callable(decide) and decision not in {key.public for key in signers.values()})
        self.stopped = False
        self.verify = lambda: verify_enrollment(enrollment, authority, binding, decision,
                                                signers["installer"].sign)
        self.verify()
        self.lock = RLock()
        self.decide = decide
        self.actors = {}
        self.expires = 0
        self.folder = folder
        self.authority = authority
        self.signers = signers
        # A synthetic stop-only capability is provisioned at enrollment.
        # It can outlast delivery and needs neither Frappe nor a live issuer.
        fence = authority.stop_identity()
        require(signers["fence"].public == fence.key)
        self.external_stop = ExternalStop(authority.scope, fence.key, clock_ns,
                                          fence.valid_from, fence.expires, self._terminate)
        self.worker = signers["worker"]
        self.process = None
        self.state = None
        self.boot = canonical({
            "binding": binding, "scope": authority.scope, "secret": list(secrets.token_bytes(32)),
            "roots": {role: signers[role].public[12:].hex() for role in (*self.votes, "fence")}
            | {"decision": decision[12:].hex()}})

    def _terminate(self):
        # Do not wait on the RPC lock or ask an unresponsive writer to stop.
        self.stopped = True
        try:
            with (self.folder / "external-stop").open("xb") as stream:
                stream.write(b"hold")
                stream.flush()
                os.fsync(stream.fileno())
            fd = os.open(self.folder, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        finally:
            self.stop()

    def recovery_point(self):
        """Custody input for this private same-boot rehearsal. Keep outside the backup."""
        with self.lock:
            require(self.process and self.state["paused"] and self.state["fenced"])
            checkpoint = self.state["checkpoint"]
            signer = self.signers["observer"]
            self.authority.require("observe", checkpoint, signer.sign)
            message = RECOVERY + checkpoint.encode() + self.boot
            return checkpoint, self.boot, signer.sign(message)

    def recover(self, point, witness):
        """Require independently retained state before and after opening in pause."""
        with self.lock:
            require(self.process is self.state is None)
            checkpoint, restored, proof = point
            require(witness() == checkpoint)
            observer = self.signers["observer"]
            self.authority.require("observe", checkpoint, observer.sign)
            require(seal.authentic(observer.public, proof, RECOVERY+checkpoint.encode()+restored))
            expected = json.loads(self.boot)
            expected["secret"] = json.loads(restored)["secret"]
            require(canonical(expected) == restored)
            previous = self.boot
            self.boot = restored
            try:
                self.open()
                require(self.state["paused"] and self.state["fenced"])
                require(self.state["checkpoint"] == checkpoint == witness())
            except BaseException as error:
                # An unverified checkpoint must never become a normal restart.
                self.boot = previous
                self.state = None
                self.stop()
                if not isinstance(error, Exception):
                    raise
                raise ValueError("held") from None

    def spawn(self, initialize):
        require(not self.stopped and not os.path.lexists(self.folder / "external-stop"))
        self.verify()
        proc = subprocess.Popen(
            [WRITER, "init" if initialize else "open"],
            cwd=self.folder, env={}, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL)
        try:
            write_frame(proc.stdin.fileno(), self.boot + b"\n", now()+7000)
            return proc
        except OSError:
            proc.kill()
            proc.wait()
            raise ValueError("held") from None

    def receive(self):
        return read_frame(self.process.stdout.fileno(), now()+7000)

    def open(self, initialize=False):
        require(self.process is None and (not initialize or self.state is None))
        self.process = self.spawn(initialize)
        try:
            fresh = self.receive()
            require(not self.stopped and not os.path.lexists(self.folder / 'external-stop'))
            require(self.state is None or self.state["checkpoint"] == fresh["checkpoint"])
            if self.observe:
                require(self.observe("opened", key=fresh["attestor"]) is True)
            self.state = fresh
        except (OSError, ValueError, KeyError):
            self.stop()
            raise ValueError("held") from None

    def stop(self):
        if self.process is not None:
            with self.process as proc:
                proc.kill()
                proc.wait(timeout=5)
            self.process = None

    def frame(self, request):
        op = request["command"]["op"]
        single = {"pause": "operator", "revoke": "source", "unlink": "source", "retire": "destination",
                  "fence": "fence"}
        roles = self.votes if op == "resume" else (*self.votes, "worker")
        if op in single:
            roles = (single[op],)
        payload = canonical(request)
        message = self.domain + payload
        context = sha256(message).hexdigest()
        signatures, actors = {}, {}
        for role in roles:
            signer = self.worker if role == "worker" else self.signers[role]
            self.authority.require(self.duties[role], context, signer.sign, actors=actors)
            signatures[role] = signer.sign(message).hex()
        if op not in single:
            decision = self.decide(message)
            if decision is not None:
                signatures["decision"] = decision.hex()
        self.authority.recheck(actors)
        self.actors = actors
        return {"payload": payload.decode(), "signatures": signatures}

    def permit(self, result):
        if self.stopped or self.process is None or self.state is not result or not result["ok"]:
            return False
        self.authority.recheck(self.actors)
        end = min(result.get("expires", self.expires), self.expires, result["deadline"])
        return end if now() < end else False

    def send(self, op, **fields):
        with self.lock:
            return self._send(op, fields)

    def _send(self, op, fields):
        require(self.process is not None)
        request = {k: self.state[k] for k in ("challenge", "checkpoint", "generation")}
        request.update(expires=now()+1800, command=dict(op=op, **fields))
        frame = self.frame(request)
        require(now() < request["expires"])
        try:
            self.expires = request["expires"]
            write_frame(self.process.stdin.fileno(), canonical(frame) + b"\n", self.expires)
            self.state = self.receive()
            if self.observe and op in ("read", "release", "lease", "retry", "vote", "resume"):
                if self.state["ok"]:
                    require(self.observe("accepted", proof=self.state["accepted"],
                                         until=self.state["accepted_until"]) is True)
            return self.state
        except (OSError, ValueError):
            self.stop()
            raise ValueError("held") from None


def deliver(session, job, peer):
    """One handoff. Unanswered work stays unresolved under its original ID."""
    event = job["event"]
    delivery = event["delivery_id"]
    require(peer("current") is True)
    lease = session.send("lease", delivery=delivery)
    require(lease["ok"])
    require(peer("prepare", event=event) is True)
    # The installed practice has the original transaction open. An absent
    # decision, stale generation or expired permit rolls it back.
    with session.lock:
        permit = False
        try:
            if peer("current") is True:
                vote = session.send("vote", delivery=delivery, token=lease["token"])
                permit = session.permit(vote)
        finally:
            committed = peer("commit", permit=permit)
    require(permit and committed is True and peer("current") is True)
    # The pinned practice checks both the original signed response and its
    # committed native row on this pipe. Never reconstruct a lost response.
    action = peer("confirm", event=event)
    require(action in ("read_final_facts", "read_corrected_facts", "review_withdrawal"))
    # An action label alone is only an acknowledgement. The chart must
    # accept the signed answer and both committed histories must agree.
    require(peer("finish") is True)
    proof = peer("committed")
    expected = {"route_id": event["route_id"], "recipient_id": event["destination_id"],
                    "delivery_id": delivery, "event_sha256": digest(event), "action": action, "status": "accepted"}
    require(type(proof) is dict and proof == expected and peer("current") is True)
    require(session.send("settle", proof=proof, token=lease["token"])["ok"])
    return True


def review(session, job, peer):
    """The private peer relay retains the transient facts packet."""
    event = job["event"]
    require(peer("current") is True)
    query = peer("begin")
    nonce = query["request_id"]
    released = False
    try:
        require(query["encounter_ref"] == event["encounter_ref"])
        require(all(event[k] == v for k, v in seal.CONTRACTS.items()))
        request = {"delivery": event["delivery_id"], "nonce": nonce, "consent": True, "finality": True,
                       "revision": job["sequence"], "source": event["source_id"], "link": event["link_id"],
                       "lineage": digest(event), "mapping": event["mapping_pin"], "facts": "2.0",
                       "relationship": "1.0", "purpose": event["purpose"]}
        require(session.send("read", **request)["ok"])
        require(peer("read", event=event, nonce=nonce) is True)
        require(peer("current") is True and peer("final", event=event, nonce=nonce) is True)
        with session.lock:
            permit = session.send("release", **request)
            released = session.permit(permit)
            if released:
                received = peer("end", release=released)
    finally:
        if not released:
            peer("end", release=False)
    require(released and received is True)
    return nonce
