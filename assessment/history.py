"""Closed comparisons for the disposable 8.6.0 encounter diagnosis surface."""
from dataclasses import dataclass, replace

import assess
from consent import Provenance, require


@dataclass(frozen=True)
class Sample:
    status: str
    visit_version: str
    verification: str
    version: str
    code: str
    actor: tuple[str, ...] | Provenance | None


def coding(condition, key):
    field = condition.get(key)
    require(isinstance(field, dict), key)
    values = field.get("coding")
    require(isinstance(values, list) and len(values) == 1 and isinstance(values[0], dict)
            and values[0].get("system") == "http://terminology.hl7.org/CodeSystem/condition-ver-status"
            and values[0].get("code"), key)
    return values[0]["code"]


def marker(condition):
    # The diagnosis service may emit only a title. Compare the generated
    # fixture markers without inferring a clinical code from free text.
    field = condition.get("code")
    require(field in ({"text": "Synthetic observation A"}, {"text": "Synthetic observation B"}), "code")
    return field["text"][-1]


def reject_mismatches(reader, other, encounter, condition):
    """Recheck only the returned references. Never send a mismatched request."""
    assess.check(reader.binding, reader.current)
    assess.check(other.binding, other.current)
    subject = reader.binding.subject
    alternate = other.binding.subject
    require(subject != alternate and reader.encounter != other.encounter, "reference")
    matches = (
        assess.belongs(encounter, "Encounter", reader.encounter, alternate, None),
        assess.belongs(condition, "Condition", reader.assertion, alternate, reader.encounter),
        assess.belongs(condition, "Condition", reader.assertion, subject, other.encounter),
    )
    require(all(match is False for match in matches), "reference")
    return len(matches)


def sample(reader, other):
    encounter = reader.read("Encounter", reader.encounter)
    condition, provenance = reader.probe()
    rejected = reject_mismatches(reader, other, encounter, condition)
    if provenance is Provenance.SCOPE_DENIED:
        actor = provenance
    else:
        require(isinstance(provenance, dict), "provenance")
        actor = organization(provenance)
    result = Sample(encounter.get("status"), encounter.get("meta", {}).get("versionId"),
                    coding(condition, "verificationStatus"), condition.get("meta", {}).get("versionId"),
                    marker(condition), actor)
    assess.check(reader.binding, reader.current)
    assess.check(other.binding, other.current)
    return result, rejected


def organization(provenance):
    agents = provenance.get("agent")
    require(isinstance(agents, list) and agents and not provenance.get("signature"), "agent")
    refs = []
    for agent in agents:
        require(isinstance(agent, dict) and isinstance(agent.get("who"), dict), "agent")
        who = agent.get("who", {})
        ref = who.get("reference", "")
        require(isinstance(ref, str) and ref.startswith("Organization/") and assess.valid(ref.partition("/")[2])
                and assess.reference(who, ref), "who")
        refs.append(ref)
    return tuple(sorted(refs))


def compare(trial, control):
    # Each step has a separately verified source state. This recognises only
    # observed counterexamples. Changed, missing or ambiguous signals stop the run.
    require(len(trial) == len(control) == 6, "control-history")
    actor = control[0].actor
    original = Sample("finished", "1", "confirmed", "1", "A", actor)
    corrected = replace(original, code="B")
    withdrawn = replace(corrected, verification="entered-in-error")
    require(control == [original] * 6, "control-history")
    require(trial[:3] == [original] * 3, "initial")
    require(trial[3:5] == [corrected] * 2, "correction")
    require(trial[5:] == [withdrawn], "withdrawal")
    # Verification changes on retraction. The assertion version stays
    # constant and cannot identify which revisions were retired.
    compared = dict.fromkeys(assess.CAPABILITIES[1:6], "constant")
    if actor is Provenance.SCOPE_DENIED:
        compared["provenance"] = actor.value
    elif actor is None:
        compared["provenance"] = "unavailable"
    return compared


def exercise(readers, apply):
    trial, control = [], []
    rejected = 0
    first, second = readers
    for action in (None, "sign", "confirm", "correct", None, "withdraw"):
        if action:
            apply(action)
        for reader, other, rows in ((first, second, trial), (second, first, control)):
            row, count = sample(reader, other)
            rows.append(row)
            rejected += count
    for reader in readers:
        assess.check(reader.binding, reader.current)
    return compare(trial, control), rejected
