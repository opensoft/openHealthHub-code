"""Local-only installed exchange qualification on disposable private pipes."""
from base64 import b64encode
from contextlib import contextmanager
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess as sp
import sys
import tempfile
from uuid import uuid4

HERE = Path(__file__).resolve().parent
CODE = HERE.parent
sys.path[:0] = [str(CODE/"frappe_qualification"), str(CODE/"ci"), str(HERE)]
import run as launcher
import screen_run as browser
from inputs import (FACTS, LINK, MAPPING, PACKAGES, IMAGE, LAYERS,
                    check_sites, package, require, verify_package)

from abandon import interruption, verify as verify_abandonment

OBSERVER = "observer.py"
CASES = {"test_activation", "test_foreign_relationship", "test_current_eligibility",
         "test_atomic_final", "test_lost_reply", "test_y_unproven", "test_z_no_shortcut",
         "test_current_facts", "test_stopped_read", "test_grant_ends", "test_x_missing_predecessor",
         "test_active_foreign", "test_after_response", "test_outage"}
ASSIGNMENTS = dict.fromkeys(CASES, 0)
ASSIGNMENTS.update(dict.fromkeys(("test_za_stop_destination", "test_zb_stop_source",
                                  "test_zc_after_observation", "test_zz_historical"), 1))
CASES = set(ASSIGNMENTS)
# Never schedule on a pair again after leaving work held or ending its
# link. Each run starts with new sites, new keys and an empty outbox.
RUNS = (
    ("test_activation", "test_active_foreign", "test_after_response",
     "test_x_missing_predecessor", "test_za_stop_destination"),
    ("test_current_eligibility", "test_current_facts", "test_foreign_relationship",
     "test_y_unproven", "test_zb_stop_source"),
    ("test_grant_ends", "test_outage", "test_z_no_shortcut", "test_zc_after_observation"),
    ("test_atomic_final", "test_lost_reply", "test_stopped_read", "test_zz_historical"),
)
ROLES = ("chart", "practice")
BENCH_PYTHON = "env/bin/python"
SITE = launcher.SITE_SCRIPT
RETENTION = "retention.py"
WEB = [*launcher.WEB, "--network=none"]
GATE = b64encode(launcher.gate().encode()).decode()


def count(passed):
    require(len(passed) == len(CASES) and set(passed) == CASES)
    return len(passed)


@contextmanager
def pool():
    active = {}
    try:
        yield active
    finally:
        launcher.cleanup(list(reversed(active.items())))


def upload(*names, folder=HERE):
    files = {}
    for name in names:
        path = folder / name
        require(path.resolve() == path and path.parent == folder and path.is_file())
        require(path.stat().st_size < 131072)
        files[name] = b64encode(path.read_bytes()).decode()
    return files


class Failure(Exception):
    def __init__(self, stage, line=0):
        self.stage = stage
        self.line = line


def receive(proc, seconds=180):
    result = launcher.receive(proc, seconds)
    if isinstance(result, dict) and "fault" in result:
        if set(result) == {"operation", "index", "fault"} and result["operation"] == "disturb":
            require(result["fault"] in ("key", "link", "verification", "restore"))
            return result
        require(set(result) == {"file", "fault"})
        stage = result.get("file")
        require(stage in ("site", "committed", "siteio", "fresh", "ended"))
        raise Failure(stage, int(result["fault"]))
    return result


def inputs(peers):
    image = json.loads(launcher.output("docker", "image", "inspect", IMAGE))[0]
    layers = image["RootFS"]["Layers"]
    require(image["Id"] == IMAGE and sha256(("\n".join(layers)+"\n").encode()).hexdigest() == LAYERS)
    return {role: package(peers, role) for role in ROLES}


def agreements(active, label):
    files = upload("approval.py")
    files[RETENTION] = GATE
    name = label+"-approval"
    proc = active[name] = launcher.launch(WEB, IMAGE, name, BENCH_PYTHON, files, "approval.py")
    data = receive(proc, 30)
    require(len(data) == 3 and proc.wait(timeout=10) == 0)
    launcher.removed(name)
    return data


def send_all(sites, action, bodies):
    for site, body in zip(sites, bodies, strict=True):
        launcher.send(site, dict(action=action, **body))
    for site in sites:
        require(receive(site) is True)


def install(active, label, packages, *, supervise=False, observer=None):
    pairs = agreements(active, label)
    files = upload(SITE, "inputs.py", "committed.py", "siteio.py", OBSERVER, "fresh.py", "ended.py")
    if supervise:
        files.update(upload("guarded.py", "schedule.py", folder=CODE/"recovery"))
    files["fixture.py"] = launcher.upload([launcher.HERE/SITE])[SITE]
    files[RETENTION] = GATE
    sites = []
    for n, pair in enumerate(pairs):
        pair["encounters"] = ["SYN-"+uuid4().hex[:14] for _ in range(17)]
        pair["subscriber"] = f"BILLING-TEST-{n+1:06d}"
        for role, other in zip(ROLES, reversed(ROLES)):
            name = f"{label}-{n}-{role}"
            payload = files | packages[role]
            if observer is not None:
                payload[OBSERVER] = b64encode(observer).decode()
            proc = active[name] = launcher.launch(WEB, IMAGE, name, BENCH_PYTHON, payload, SITE)
            sites.append(proc)
            launcher.send(proc, {"site": pair["names"][role], "peer": pair["names"][other],
                                      "role": role, "mapping_key": pair["mapping_key"], "cfg": pair["cfg"], "uid": pair["uid"], "patient": pair["patient"],
                                      "encounters": pair["encounters"], "subscriber": pair["subscriber"]})
    tokens = [receive(p, 240)["integration"] for p in sites]
    send_all(sites, "migrate", [{"peer_token": tokens[i ^ 1]} for i in range(len(sites))])
    for step in range(4):
        for published in ([False, True] if step else [True]):
            send_all(sites, "stage", [{"proof": p["proofs"][step], "published": published}
                                     for p in pairs for _ in ROLES])
    rows = []
    for site in sites:
        launcher.send(site, {"action": "inventory"})
        rows.append(receive(site))
    check_sites(rows)
    send_all(sites, "supervise" if supervise else "serve", [{} for _ in sites])
    return sites, [{"tenant_id": p["cfg"]["tenant"], "source_id": p["cfg"]["chart"],
                        "destination_id": p["cfg"]["practice"], "link_id": p["uid"],
                        "route_id": str(uuid4()), "purpose": "billing", "profile": "openchart-billing-v1",
                        "facts_pin": FACTS, "link_pin": LINK, "mapping_pin": MAPPING} for p in pairs]


def authority(sites, bindings, binding):
    if binding not in bindings[:2]:
        return False
    start = 2 * bindings.index(binding)
    pair = sites[start:start+2]
    for peer in pair:
        launcher.send(peer, {"action": "authority", "binding": binding})
    votes = [receive(peer, 2) for peer in pair]
    return len(votes) == 2 and all(vote is True for vote in votes)


def location(text):
    allowed = {"control", "controller", "screen_cases", "test_activation", "test_delivery",
               "test_review", "test_withdrawal", "observer", "handoff"}
    frames = [(name, int(line)) for name, line in re.findall(
        r"(?:^| )([a-z_]+)\.py@(\d{1,4})(?= |$)", text, re.ASCII) if name in allowed]
    return frames[-1] if frames else ("qualification", 0)


class Assignments:
    def __init__(self):
        self.current = None
        self.passed = []

    def begin(self, case):
        require(case in CASES and self.current is None and case not in self.passed)
        self.current = case
        return ASSIGNMENTS[case]

    def finish(self, case):
        require(self.current is not None and self.current == case)
        self.passed.append(case)
        self.current = None


class Handoff:
    def __init__(self, sites):
        self.sites = sites
        self.frames = {}
        self.reads = {}

    @staticmethod
    def call(site, action, **data):
        launcher.send(site, dict(action=action, **data))
        return receive(site, 20)

    def handle(self, index, operation, **data):
        require(type(index) is int and (index in (0, 2) or index == 1 and operation == "ledger"))
        source, practice = self.sites[2*index:2*index+2]
        if operation in ("end_link", "enable_history", "authorize_history", "prior"):
            votes = [self.call(peer, operation, **data) for peer in (source, practice)]
            return all(vote is True for vote in votes)
        if operation == "submitted":
            return self.call(practice, operation, **data)
        if operation == "withdraw":
            if data["permitted"]:
                require(self.handle(index, "enable_history"))
            return self.call(source, operation, **data)
        if operation in ("begin_review", "direct_read", "read", "current", "disturb",
                         "end_review", "history", "status"):
            return self.review(index, operation, source, practice, data)
        if operation in ("preservation", "withdrawn"):
            if operation == "preservation":
                return self.call(practice, operation)
            result = self.call(source, operation, **data)
            require(result == self.call(practice, operation, **data))
            return result
        return self.delivery(index, operation, source, practice, data)

    def review(self, index, operation, source, practice, data):
        if operation == "begin_review":
            require(index not in self.reads)
            query = self.call(practice, operation, **data)
            self.reads[index] = query.pop("frame")
            return query
        if operation == "direct_read":
            require(index == 2)
            frame = self.reads.pop(index)
            result = self.call(source, "read", frame=frame, **data)
            require(self.call(source, "current", **data) is True)
            answer = b64encode(bytes.fromhex(result["packet"])).decode()
            return self.call(practice, "finish", answer=answer)
        if operation == "read":
            return self.call(source, operation, frame=self.reads[index], **data)
        if operation in ("current", "disturb"):
            require(index in self.reads)
            return self.call(source, operation, **data)
        if operation == "end_review":
            self.reads.pop(index)
            raw = data["packet"]
            answer = b64encode(bytes.fromhex(raw)).decode() if raw else None
            return self.call(practice, "finish", answer=answer)
        if operation == "history":
            observed = self.call(practice, operation, **data)
            require(observed == self.call(source, operation, **data))
            observed.pop("digest")
            return observed
        if operation == "status":
            return self.call(practice, operation, **data)

    def delivery(self, index, operation, source, practice, data):
        if operation == "ledger":
            return self.call(source, "ledger") | self.call(practice, "ledger")
        if operation in ("source", "sign"):
            return self.call(source, operation, **data)
        if operation == "start":
            require(index not in self.frames)
            self.frames[index] = self.call(source, "start", **data)
            return True
        require(index in self.frames)
        if operation == "deliver":
            return self.call(practice, "receive", frame=self.frames[index])
        if operation == "confirm":
            return self.call(practice, "confirm", **data)
        if operation == "finish":
            self.frames.pop(index)
            answer = self.call(practice, "resolve", **data)
            return self.call(source, "finish", answer=answer)
        raise ValueError("unknown handoff")


def complete_case(request, cases, assignment):
    case = request["case"]
    require(case in cases and case not in assignment.passed)
    if request["ok"] is not True:
        raise Failure(*location(request["where"]))
    assignment.finish(case)


def select_pair(assignment, cases, case, sites, bindings):
    require(case in cases)
    if assignment.begin(case) == 1:
        return Handoff(sites[2:4]+sites[:2]+sites[4:]), [bindings[1], bindings[0], bindings[2]]
    return Handoff(sites), bindings


def relay(hub, admin, client, name, bindings, sites, cases):
    require(receive(admin, 240) == "installed")
    launcher.send(hub, "installed")
    assignment = Assignments()
    passed = assignment.passed
    handoff = Handoff(sites)
    while True:
        request = receive(hub)
        if "results" in request:
            break
        if "case" in request:
            complete_case(request, cases, assignment)
            launcher.send(hub, "received")
        elif "browser" in request:
            launcher.send(hub, browser.browser_request(client, request, name))
        elif "operation" in request and "index" in request:
            launcher.send(hub, handoff.handle(**request))
        elif set(request) == {"authority"}:
            launcher.send(hub, authority(sites, bindings, request["authority"]))
        elif set(request) == {"bindings"}:
            require(not handoff.frames and not handoff.reads)
            handoff, selected = select_pair(assignment, cases, request["bindings"], sites, bindings)
            launcher.send(hub, selected)
        else:
            browser.site_request(admin, hub, request)
    require(not handoff.frames and not handoff.reads and assignment.current is None)
    browser.observe(name)
    require(browser.browser_request(client, {"browser": "reset"}, name) == {})
    result = request["results"]
    require(passed == sorted(cases))
    require(result == {"count": len(cases), "passed": passed, "failed": []})
    return passed


def verify_preflight(log):
    gate = (b"Loopback verified, no external routes, independent watchdog active.\n"
            b"Fresh trust rejects prior signature. Teardown, 24h and day-30 boundaries verified.\n")
    require(log == gate + b"Watchdog armed with disposable canaries\n"
            b"Independent watchdog expired. Abandoned namespace and volatile mounts removed.\n"
            + gate + b"Entry preflight passed.\n")


def prepare():
    image = sp.check_output(["docker", "build", "--quiet", "--target", "exchange",
                             "-f", "ci/Dockerfile.delivery", "."], cwd=CODE, timeout=120,
                            text=True).strip()
    require(re.fullmatch("sha256:[0-9a-f]{64}", image))
    probe = ("import sys;sys.path.insert(0,sys.argv[1]);"
             "import delivery;delivery.preflight(sys.argv[2])")
    checked = sp.run([sys.executable, "-IB", "-c", probe, CODE/"ci", image],
                     capture_output=True, timeout=124, check=True)
    require(not checked.stderr)
    verify_preflight(checked.stdout)
    return image


def qualify(active, label, sites, bindings, image, cases):
    require(len(sites) == 6 and all(site.poll() is None for site in sites))
    tests = launcher.upload([launcher.HERE/name for name in
                             ("controller.py", "scenarios.py", "inspection.py")])
    tests.update(upload("test_activation.py", "test_delivery.py", "test_review.py", "control.py", "handoff.py",
                        "test_withdrawal.py", OBSERVER))
    tests["cases.json"] = b64encode(json.dumps([sorted(CASES), cases]).encode()).decode()
    tests["screen_cases.py"] = b64encode(browser.browser_files()[0]).decode()
    participant = upload("client.py", "session.py", "transport.py", folder=CODE/"participant")
    tests.update({"participant/"+key: val for key, val in participant.items()})
    with tempfile.TemporaryDirectory() as tmp:
        profile = Path(tmp)/"seccomp.json"
        driver = browser.inputs(profile)
        hub = active[label] = launcher.launch(launcher.HUB, image, label, "python3", tests, "control.py")
        require(receive(hub) == "ready")
        cid = launcher.output("docker", "inspect", "-f", "{{.Id}}", label)
        require(re.fullmatch("[0-9a-f]{64}", cid))
        files = launcher.upload(launcher.CLIENT + [launcher.HERE/SITE, launcher.HERE/"inspection.py"])
        files[RETENTION] = GATE
        web = label+"-web"
        admin = active[web] = launcher.launch([*launcher.WEB, "--network=container:"+cid],
                                               launcher.IMAGE, web, BENCH_PYTHON, files, SITE)
        name = label+"-browser"
        client = browser.browser(active, name, cid, driver, profile, browser.browser_files()[1])
        return relay(hub, admin, client, name, bindings, sites, cases)


def main(peers):
    count([name for cases in RUNS for name in cases])
    packages = inputs(peers)
    image = prepare()
    verify_abandonment(launcher, WEB, GATE)
    passed = []
    for cases in RUNS:
        label = "ohh-010-"+uuid4().hex
        with pool() as active:
            sites, bindings = install(active, label, packages)
            passed.extend(qualify(active, label, sites, bindings, image, cases))
        require(all(p.returncode == 0 for p in active.values()))
    print(f"Verified {len(RUNS)} independent runs, each with 6 migrated peers, 2 tenant bindings, "
          f"1 direct control and 1 administration site. {count(passed)} installed cases and removal.")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("expected pinned local peer directory")
    try:
        main(Path(sys.argv[1]).resolve(strict=True))
    except Failure as fault:
        print("Stopped at", fault.stage, fault.line)
        raise SystemExit(1)
    except Exception as error:
        trace = error.__traceback__
        line = 0
        while trace:
            if trace.tb_frame.f_code.co_filename == __file__:
                line = trace.tb_lineno
            trace = trace.tb_next
        print("Stopped at launcher", line)
        raise SystemExit(1)
