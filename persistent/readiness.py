"""PD9 evidence reconciliation for trusted reviewers. No site operation or grant.

The collector verifies signatures, reviewer independence and provider receipts
before calling this reducer. Digest references identify that external evidence.
A structurally complete report alone is never proof of its authenticity.
"""
from hashlib import sha256
import json
import re

ARTIFACTS = ("binary", "configuration", "signer", "guide", "trust", "profile",
             "distribution", "contracts", "dependencies", "mapping")
REVISIONS = ("assembly", "spec", "code", "chart", "practice", "chart_spec", "practice_spec")
SCENARIOS = tuple(f"PD{group}.{i}" for group, n in enumerate((3, 3, 4, 6, 9, 3, 3, 3, 3), 1)
                  for i in range(1, n+1))
LOCAL = ("inherited_1075", "strict", "assembly_gate", "build", "review", "security")
SYNTHETIC = (*SCENARIOS, "installed", "controlled", "timing_trial", "simulation",
             "automated_response", "turnover", "abandonment", "retention", "recovery")
HOSTED = ("spec_ci", "code_ci", "assembly_ci", "private_pins", "heads", "protections")
REQUIRED = (*LOCAL, *SYNTHETIC, *HOSTED)
PROVIDERS = ("SonarCloud", "Sourcery")
SITE = ("site", "region", "target", "parties", "nominee", "custodians", "operations",
        "policies", "reversal", "independent_review", "change_window", "acceptance", "installation")
ROUTE = ("activation", "source_grant", "destination_grant", "publication", "link",
         "consent", "stop", "route_window", "monitoring", "attendance")
COUNTS = ("skipped", "gaps", "findings", "threads")


def digest(value, size=64):
    return (type(value) is str and len(value) == size and value != "0"*size
            and re.fullmatch("[0-9a-f]+", value) is not None)


def fingerprint(candidate):
    if (type(candidate) is not dict or candidate.keys() != {*ARTIFACTS, *REVISIONS}
            or not all(digest(candidate[k]) for k in ARTIFACTS)
            or not all(digest(candidate[k], 40) for k in REVISIONS)):
        raise ValueError("incomplete candidate")
    return sha256(json.dumps(candidate, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def zero(row, *keys):
    return all(type(row.get(k)) is int and row[k] == 0 for k in keys)


def exact(row, scope, *fields):
    return type(row) is dict and row.keys() == {"scope", *fields} and row["scope"] == scope


def cleared(row, scope):
    return (exact(row, scope, "reviewer", "outcome", "proof", *COUNTS)
            and digest(row["reviewer"]) and digest(row["proof"])
            and row["outcome"] == "passed" and zero(row, *COUNTS))


def provider(row, name, scope, primary):
    if type(row) is not dict or not zero(row, "findings") or not digest(row.get("proof")):
        return False
    if row.get("provider") != name:
        return False
    fields = ("provider", "outcome", "proof", "required", "findings")
    if type(row.get("required")) is not bool:
        return False
    if row.get("outcome") == "passed":
        return exact(row, scope, *fields)
    if (not digest(primary) or row["required"] or row.get("outcome") not in ("cancelled", "skipped", "unavailable")
            or not exact(row, scope, *fields, "alternative")):
        return False
    alt = row["alternative"]
    proofs = ("diagnostic", "retry", "coverage", "decision")
    return (exact(alt, scope, "provider", "reviewer", "outcome", "gaps", "findings", *proofs)
            and alt["provider"] == name and alt["reviewer"] != primary and digest(alt["reviewer"])
            and alt["outcome"] == "equivalent" and zero(alt, "gaps", "findings")
            and all(digest(alt[k]) for k in proofs)
            and len({row["proof"], *(alt[k] for k in proofs)}) == 5)


def boundary(scope, site, fields):
    return sha256(json.dumps([scope, {k: site.get(k) for k in fields}],
                             sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def acceptance_scope(scope, site):
    return boundary(scope, site, SITE[:-2])


def site_scope(scope, site):
    return boundary(scope, site, SITE[:-1])


def route_scope(scope, site):
    return boundary(scope, site, (*SITE, *ROUTE[1:]))


def references(provider):
    yield provider["proof"]
    if "alternative" in provider:
        for key in ("diagnostic", "retry", "coverage", "decision"):
            yield provider["alternative"][key]


def site_gaps(site, scope, proofs):
    seen = set(proofs)
    gaps = ["unknown_site_input"] if site.keys() - set(SITE + ROUTE) else []
    for name in (*SITE, *ROUTE):
        row = site.get(name)
        expected = scope
        if name == "acceptance":
            expected = acceptance_scope(scope, site)
        if name == "installation":
            expected = site_scope(scope, site)
        if name == "activation":
            expected = route_scope(scope, site)
        if not exact(row, expected, "proof") or not digest(row["proof"]) or row["proof"] in seen:
            gaps.append(name)
        else:
            seen.add(row["proof"])
    return gaps


def open_gates(evidence, passed, providers, eligible, proofs, primary):
    reasons = set(REQUIRED) - passed.keys()
    reasons.update(set(PROVIDERS) - set(eligible))
    if len(proofs) != len(set(proofs)):
        reasons.add("duplicate_proof")
    if evidence.keys() - set(REQUIRED):
        reasons.add("unknown_gate")
    if providers.keys() - set(PROVIDERS):
        reasons.add("unknown_provider")
    if primary and passed.get("security", {}).get("reviewer") == primary:
        reasons.add("independence")
    return sorted(reasons)


def report(candidate, evidence, providers, site):
    scope = fingerprint(candidate)
    passed = {k: row for k, row in evidence.items() if k in REQUIRED and cleared(row, scope)}
    primary = passed.get("review", {}).get("reviewer")
    clean = (len({row["proof"] for row in passed.values()}) == len(passed)
             and not evidence.keys() - set(REQUIRED))
    local = (clean and passed.keys() >= set(LOCAL)
             and passed["security"]["reviewer"] != primary)
    synthetic = clean and passed.keys() >= set(SYNTHETIC)
    eligible = [name for name in PROVIDERS if provider(providers.get(name), name, scope, primary)]
    proofs = [row["proof"] for row in passed.values()]
    for name in eligible:
        proofs.extend(references(providers[name]))
    hosted = (clean and len(proofs) == len(set(proofs))
              and passed.keys() >= set(HOSTED) and providers.keys() == set(PROVIDERS)
              and len(eligible) == len(PROVIDERS))
    limited = [name for name in eligible if providers[name]["outcome"] != "passed"]
    qualified = local and synthetic and hosted
    gaps = site_gaps(site, scope, proofs)
    reasons = open_gates(evidence, passed, providers, eligible, proofs, primary)
    accepted = qualified and "unknown_site_input" not in gaps and not set(SITE[:-1]).intersection(gaps)
    installed = accepted and "installation" not in gaps
    return {"local": local, "synthetic": synthetic, "hosted": hosted, "qualified": qualified,
                "limited": limited, "site_gaps": gaps, "installation_evidence": installed,
                "activation_evidence": installed and not gaps, "authorized": False,
                "site_acceptance": accepted, "open_gates": reasons}
