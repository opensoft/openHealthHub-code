"""External assertions only. Exercise both tenants, prior owners and interrupted operators."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from uuid import uuid4

import seal
import target
import drill
import accept

check = target.check


def installed(prior, delta, packages, group, approval):
    import rehearsal
    identities = []
    with drill.peers_with_readers() as active, ExitStack() as resources:
        _, files = seal.verify(prior[0], **prior[1])
        frame = drill.verify_adapters(files)
        sites, bindings = drill.sites.install(active, "ohh-013-"+uuid4().hex, packages, supervise=True,
                                             observer=files["adapters/observer.py"])
        paths = []
        for i, case in enumerate(group):
            machine = resources.enter_context(target.private(*prior, drill.dependencies()))
            machine.provision(bindings[i])
            check(machine.empty(), "occupied")
            machine.command("apply")
            pair = sites[2:4]+sites[:2]+sites[4:] if i else sites
            path = rehearsal.Work(pair, bindings[i], machine, frame)
            resources.callback(path.stop)
            task = accept.transaction(machine, path)
            path.review(task, 0)
            path.populate(case)
            paths.append(path)
            identities.append(machine.identities())
        left, right = identities
        check(left["keys"].isdisjoint(right["keys"]), "trust")
        for key in ("target", "ledger", "witness", "peer", "scope"):
            check(left[key] != right[key], "isolation")
        control = paths[0].relay.handle(2, "ledger")
        before = [path.preserved() for path in paths]
        controls = transitions(paths, group, delta, approval)
        for case, path, console in zip(group, paths, controls):
            check(rehearsal.clock() < path.baseline["expires"], "expired transition")
            if case == rehearsal.REVOKED:
                assert_retired(path, console)
            else:
                assert_return(path, console, case)
            check(before == [p.preserved() for p in paths], "changed practice or source")
            check(control == path.relay.handle(2, "ledger"), "control")
        for machine in (p.operator for p in paths):
            check(machine.quiet(), "surviving process")
    check(all(site.returncode == 0 for site in active.values()), "peer shutdown")
    print("Verified two disjoint installations, six peers, control and removal", *group, flush=True)


def transitions(paths, group, delta, approval):
    import rehearsal
    check(len(paths) == len(group) == 2, "pair required")
    check(paths[0].operator.identity != paths[1].operator.identity, "repeated target")
    # These use only the two stopped, independent installations. Join before any peer calls.
    with ThreadPoolExecutor(max_workers=2) as executor:
        work = [executor.submit(rehearsal.upgrade, path, delta, case, approval)
                for path, case in zip(paths, group)]
        return [pending.result() for pending in work]


def mixed(report):
    return {name: report | {name: 0 if name == "generation" else None} for name in report}


def challenge(console, source, destination):
    # A distinct coordinator cannot supersede a durable intent.
    other = type(console)(console.target, console.upgrade, console.plan | {"identity": "ab"*32},
                          console.approval)
    before = console.target.snapshot()
    other.command("advance", source, refuse=True)
    # A different valid baseline cannot reuse this identity.
    baseline = console.plan["baseline"] | {"owner": "cd"*32}
    other.plan = console.plan | {"baseline": baseline}
    other.command("advance", source, refuse=True)
    console.command("start", destination, refuse=True)
    check(before == console.target.snapshot(), "conflicting coordinator")


def preflight(console, source, target):
    before = target.snapshot()
    check(console.command("plan", source) == console.plan, "plan")
    for report in mixed(source).values():
        console.command("advance", report, refuse=True)
    baseline = console.plan["baseline"] | {"jobs": 42}
    other = type(console)(target, console.upgrade, console.plan | {"baseline": baseline},
                          console.approval)
    other.command("plan", source, refuse=True)
    other.command("advance", source, refuse=True)
    check(target.snapshot() == before, "preflight mutation")


def exercise_boundary(console, path, number, reports, result, previous):
    destination = console.plan["to"]
    if number == 0:
        path.operator.command("start", refuse=True)
        challenge(console, reports, destination)
    if number in (1, 10):
        console.command("start", destination, refuse=True)
        resumed = console.reopen(previous)
        check(resumed.command("advance", reports) == result, "lost reply")
        check(resumed.expected == console.expected, "receipt stamp")
    if number == 1:
        path.operator.command("start", refuse=True)


def verify_moves(console, path, case):
    import rehearsal
    source, destination = console.plan["from"], console.plan["to"]
    preflight(console, source, path.operator)
    seen = set()
    intermediate = source | {"database": destination["database"]}
    expected = [source]*11+[intermediate]*3+[destination]*7
    for stage in rehearsal.STAGES:
        for phase in ("intent", "applied", "verified"):
            number = len(seen)
            reports = expected[number]
            previous = console.expected
            result = console.command("advance", reports)
            check((result["action"], result["phase"]) == (stage, phase), "lost progress")
            check(result["complete"] == (number == 20), "release")
            check(result["stamp"] not in seen, "replayed stage")
            seen.add(result["stamp"])
            exercise_boundary(console, path, number, reports, result, previous)
    check(len(seen) == 21, "missing boundary")
    check(result == console.command("advance", destination), "lost completion")
    console.command("start", source, refuse=True)
    check(console.command("health", destination) == {"health": "ready"}, "readiness")
    snapshot = path.operator.snapshot()
    for report in mixed(destination).values():
        console.command("start", report, refuse=True)
    check(path.operator.snapshot() == snapshot, "mixed component")
    check(path.operator.quiet(), "unapproved sender")
    print("Reopened all 21 boundaries, rejected stale and premature service", case, flush=True)


def assert_retired(path, console):
    import rehearsal
    row = path.operator.view("""
item = root/"transition/20"
out(json.loads(item.read_bytes()[32:])["data"]["after"])
""")
    rehearsal.population(row)
    current = path.enter(console, "start", console.plan["to"])
    check(current["path"] == "paused" and path.operator.executable() ==
          console.meta["sha256"][seal.BINARY], "candidate")
    check(path.call("approver", "resume")["result"] == "denied", "revoked")
    check(path.status()["path"] == "paused", "revival")
    # The serving supervisor owns the exclusive lock for this entire session.
    check(console.command("advance", console.plan["to"], refuse=True) == {"error": "busy"},
          "parallel coordinator")
    path.stop()
    restarted = path.enter(console, "start", console.plan["to"])
    check(restarted["path"] == "paused" and path.status()["receipts"] == 1, "restart")
    check(path.call("approver", "resume")["result"] == "denied", "revived route")
    path.stop()
    print("Revocation and both fences verified on upgraded process", flush=True)


def assert_return(path, console, case):
    path.reverse(console, case)
    reports = console.plan["from"] | {"generation": 3, "database": console.plan["to"]["database"]}
    console.command("start", console.plan["to"], refuse=True)
    console.command("earlier", console.plan["from"], refuse=True)
    console.command("earlier", console.plan["from"] | {"generation": 3}, refuse=True)
    ready = path.enter(console, "earlier", reports)
    check(ready["generation"] == (2 if case == "coordinated" else 1), "generation")
    check(ready["path"] == "paused", "automatic handback")
    check(path.operator.executable() == path.operator.metadata["sha256"][seal.BINARY], "earlier")
    path.reconcile_return(case)
    path.stop()
    print("Verified earlier executable, exact receipt and single authorized path", case, flush=True)
