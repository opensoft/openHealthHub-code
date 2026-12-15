"""Closed comparisons for the disposable 8.6.0 encounter diagnosis surface."""
from dataclasses import dataclass, replace

import assess
from consent import require


@dataclass(frozen=True)
class Sample:
    status: str
    visit_version: str
    verification: str
    version: str
    code: str
    actor: str | None


def coding(condition, key):
    values = condition.get(key, {}).get("coding")
    require(isinstance(values, list) and len(values) == 1 and values[0].get("code"), key)
    return values[0]["code"]


def marker(condition):
    # The diagnosis service may emit only a title. Compare the generated
    # fixture markers without inferring a clinical code from free text.
    field = condition.get("code")
    require(field in ({"text": "Synthetic observation A"}, {"text": "Synthetic observation B"}), "code")
    return field["text"][-1]


def sample(reader):
    encounter = reader.read("Encounter", reader.encounter)
    condition, provenance = reader.probe()
    actor = organization(provenance) if provenance is not None else None
    assess.check(reader.binding, reader.current)
    return Sample(encounter.get("status"), encounter.get("meta", {}).get("versionId"),
                  coding(condition, "verificationStatus"), condition.get("meta", {}).get("versionId"),
                  marker(condition), actor)


def organization(provenance):
    agents = provenance.get("agent")
    require(isinstance(agents, list) and agents and not provenance.get("signature"), "agent")
    for agent in agents:
        who = agent.get("who", {})
        ref = who.get("reference", "")
        require(ref.startswith("Organization/") and assess.valid(ref.partition("/")[2])
                and "identifier" not in who, "who")
    return "organization"


def compare(trial, control):
    # Each step has a separately verified source state. This recognises only
    # observed counterexamples. Changed, missing or ambiguous signals stop the run.
    original = Sample("finished", "1", "confirmed", "1", "A", "organization")
    missing = all(row.actor is None for row in (*trial, *control))
    if missing:
        original = replace(original, actor=None)
    corrected = replace(original, code="B")
    withdrawn = replace(corrected, verification="entered-in-error")
    require(control == [original] * 6, "control-history")
    require(trial[:3] == [original] * 3, "initial")
    require(trial[3:5] == [corrected] * 2, "correction")
    require(trial[5:] == [withdrawn], "withdrawal")
    # The verification field DOES change on retraction. The assertion version
    # and its unversioned target stay constant, so cannot name retired revisions.
    compared = dict.fromkeys(("finality", "confirmation", "provenance",
                          "correction", "withdrawal"), "constant")
    if missing:
        compared["provenance"] = "unavailable"
    return compared


def exercise(readers, apply):
    trial, control = [], []
    for action in (None, "sign", "confirm", "correct", None, "withdraw"):
        if action:
            apply(action)
        trial.append(sample(readers[0]))
        control.append(sample(readers[1]))
    for reader in readers:
        assess.check(reader.binding, reader.current)
    return compare(trial, control)
