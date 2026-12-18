"""Trusted synthetic controller for the private persistent writer and peer pipes.

Only the installation harness owns these capabilities. No listener, arbitrary
location, receipt lookup, implicit grant or API for externally supplied frames.
"""
from hashlib import sha256
import json
import secrets
import select
import subprocess
import time

from distribution import seal


def canonical(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def digest(data):
    return sha256(canonical(data)).hexdigest()


def now():
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME) // 1_000_000


def require(condition):
    if not condition:
        raise ValueError("held")


class Session:
    """Own one private pipe. A restart never creates a new installation."""
    domain = b"openHealthHub/persistent/writer/v1\0"
    duties = {"worker": "deliver", "source": "source-grant", "destination": "destination-grant",
              "operator": "pause", "approver": "publish", "observer": "observe", "fence": "fence"}
    votes = ("source", "destination", "operator", "approver", "observer")

    def __init__(self, folder, binding, authority, signers):
        self.folder = folder
        self.authority = authority
        self.signers = signers
        self.worker = signers["worker"]
        self.process = None
        self.state = None
        self.boot = canonical(dict(
            binding=binding, scope=authority.scope, secret=list(secrets.token_bytes(32)),
            roots={role: signers[role].public[12:].hex() for role in (*self.votes, "fence")}))

    def spawn(self, initialize):
        proc = subprocess.Popen(
            ["/run/openhealthhub/persistent", "init" if initialize else "open"],
            cwd=self.folder, env={}, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL)
        try:
            proc.stdin.write(self.boot + b"\n")
            proc.stdin.flush()
            return proc
        except OSError:
            proc.kill()
            proc.wait()
            raise ValueError("held") from None

    def receive(self):
        pipe = self.process.stdout
        require(select.select([pipe], [], [], 7)[0])
        line = pipe.readline(8192)
        require(line.endswith(b"\n"))
        return json.loads(line)

    def open(self, initialize=False):
        require(self.process is None and (not initialize or self.state is None))
        self.process = self.spawn(initialize)
        try:
            fresh = self.receive()
            require(self.state is None or self.state["checkpoint"] == fresh["checkpoint"])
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
        single = {"pause": "operator", "revoke": "source", "retire": "destination",
                  "fence": "fence"}
        roles = self.votes if op == "resume" else (*self.votes, "worker")
        if op in single:
            roles = (single[op],)
        payload = canonical(request)
        message = self.domain + payload
        context = sha256(message).hexdigest()
        signatures = {}
        for role in roles:
            signer = self.worker if role == "worker" else self.signers[role]
            self.authority.require(self.duties[role], context, signer.sign)
            signatures[role] = signer.sign(message).hex()
        return {"payload": payload.decode(), "signatures": signatures}

    def send(self, op, **fields):
        require(self.process is not None)
        request = {k: self.state[k] for k in ("challenge", "checkpoint", "generation")}
        request.update(expires=now()+1800, command=dict(op=op, **fields))
        frame = self.frame(request)
        require(now() < request["expires"])
        try:
            self.process.stdin.write(canonical(frame) + b"\n")
            self.process.stdin.flush()
            self.state = self.receive()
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
    permit = False
    try:
        if peer("current") is True:
            vote = session.send("vote", delivery=delivery, token=lease["token"])
            if vote["ok"] and now() < vote["expires"]:
                permit = vote["expires"]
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
    expected = dict(route_id=event["route_id"], recipient_id=event["destination_id"],
                    delivery_id=delivery, event_sha256=digest(event), action=action, status="accepted")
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
        request = dict(delivery=event["delivery_id"], nonce=nonce, consent=True, finality=True,
                       revision=job["sequence"], source=event["source_id"], link=event["link_id"],
                       lineage=digest(event), mapping=event["mapping_pin"], facts="2.0",
                       relationship="1.0", purpose=event["purpose"])
        require(session.send("read", **request)["ok"])
        require(peer("read", event=event, nonce=nonce) is True)
        require(peer("current") is True and peer("final", event=event, nonce=nonce) is True)
        released = session.send("release", **request)["ok"]
    finally:
        received = peer("end", release=released)
    require(released and received is True)
    return nonce
