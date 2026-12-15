"""Read-only evidence comparisons. No persistence, grants or exchange client."""
from dataclasses import dataclass
import re

RELEASE = "ffc403fa9e3df16fd2fc5e24d6064d89ddc2fa7970113d06974556c9f6f17eb8"
ORIGIN = "https://127.0.0.1:9443"
ISSUER = ORIGIN + "/oauth2/default"
AUDIENCE = ORIGIN + "/apis/default/fhir"
RESOURCES = ("Patient", "Encounter", "Condition", "Provenance")
SCOPES = frozenset("patient/" + name + ".r" for name in RESOURCES)
CAPABILITIES = ("identity", "finality", "confirmation", "provenance",
                "correction", "withdrawal", "permission", "link")
ID = re.compile(r"[A-Za-z0-9.-]{1,64}")


class Refused(ValueError):
    """Only fixed reason codes may cross the reader boundary."""


def valid(value):
    return isinstance(value, str) and value not in (".", "..") and ID.fullmatch(value)


@dataclass(frozen=True)
class Binding:
    release: str
    issuer: str
    audience: str
    subject: str
    link: str
    scopes: frozenset[str]


def check(binding, current):
    try:
        live = current()
    except (ValueError, OSError, LookupError):
        raise Refused("binding") from None
    if not (isinstance(binding, Binding) and binding.release == RELEASE
            and binding.issuer == ISSUER and binding.audience == AUDIENCE
            and valid(binding.subject) and valid(binding.link)
            and isinstance(binding.scopes, frozenset) and binding.scopes == SCOPES
            and live == binding):
        raise Refused("binding")


def reference(value, expected):
    return (isinstance(value, dict) and value.get("reference") == expected
            and isinstance(expected, str)
            and ("type" not in value or value["type"] == expected.partition("/")[0])
            and "identifier" not in value)


def belongs(row, kind, key, patient, parent):
    if not isinstance(row, dict) or row.get("resourceType") != kind or row.get("id") != key:
        return False
    if kind == "Patient":
        return patient == key
    if kind == "Provenance":
        targets = row.get("target")
        return (isinstance(targets, list) and len(targets) == 1
                and reference(targets[0], parent))
    if not reference(row.get("subject"), "Patient/" + patient):
        return False
    return kind == "Encounter" or reference(row.get("encounter"), "Encounter/" + parent)


def observe(binding, current, get, kind, key, parent=None):
    """GET a single known resource. The caller supplies a TLS-bound nonredirecting reader."""
    try:
        check(binding, current)
        if (kind not in RESOURCES or not valid(key)
                or (kind == "Patient" and binding.subject != key)
                or (kind == "Condition" and not valid(parent))
                or (kind == "Provenance" and not versioned(parent))):
            raise Refused("reference")
        if kind == "Provenance":
            # Do not trust a caller-supplied string as evidence of target ownership.
            resource, identifier, _, revision = parent.split("/")
            target = get(AUDIENCE + "/" + resource + "/" + identifier)
            check(binding, current)
            if (not isinstance(target, dict) or target.get("resourceType") != resource
                    or target.get("id") != identifier
                    or not reference(target.get("subject"), "Patient/" + binding.subject)
                    or not isinstance(target.get("meta"), dict)
                    or target["meta"].get("versionId") != revision):
                raise Refused("reference")
        row = get(AUDIENCE + "/" + kind + "/" + key)
        check(binding, current)
        if not belongs(row, kind, key, binding.subject, parent):
            raise Refused("reference")
        return row
    except (OSError, TimeoutError):
        raise Refused("transport") from None


def versioned(ref):
    parts = ref.split("/") if isinstance(ref, str) else []
    return (len(parts) == 4 and parts[0] in ("Condition", "Encounter")
            and valid(parts[1]) and parts[2] == "_history" and valid(parts[3]))


@dataclass(frozen=True)
class Revision:
    subject: str
    encounter: str
    assertion: str
    version: str

    def known(self):
        return all(valid(v) for v in (self.subject, self.encounter, self.assertion, self.version))


@dataclass(frozen=True)
class Attestation:
    revision: Revision
    actor: str
    exact: bool


@dataclass(frozen=True)
class History:
    initial: Revision
    successor: Revision
    repeated: Revision
    predecessor: Revision | None
    withdrawn: frozenset[Revision] | None
    explicit: bool


def signal(first, last, stable):
    """A changed field alone never proves the cause of a change."""
    if stable is True and first and first == last:
        return "unsupported"
    return "unproven"


def attest(expected, clinician, negative, positive, stable):
    """Compare an independently verified act with a control known to lack it."""
    if (stable is True and expected.known() and valid(clinician) and negative is None
            and isinstance(positive, Attestation) and positive.exact is True
            and positive == Attestation(expected, clinician, True)):
        return "supported"
    return "unproven"


def lineage(row, initial, successor, retired):
    if (not initial.known() or not successor.known() or initial.version == successor.version
            or (initial.subject, initial.encounter, initial.assertion) !=
               (successor.subject, successor.encounter, successor.assertion)
            or row.initial != initial or row.successor != successor or row.repeated != successor):
        return "unproven", "unproven"
    correct = row.predecessor == initial
    withdrawn = (row.explicit is True and retired and row.withdrawn == retired
                 and set(retired) <= {initial, successor})
    return ("supported" if correct else "unproven",
            "supported" if withdrawn else "unproven")


def loss(prior, confirmed, control, response, start, end):
    if (not all(x is True for x in (prior, confirmed, control))
            or response not in ("denied", "allowed")
            or type(start) is not int or type(end) is not int or not 0 <= start <= end
            or end - start > 600_000):
        return "unproven", None
    return ("supported" if response == "denied" else "unsupported", end - start)


REASONS = {"supported": {"distinct", "exact", "denied"},
           "unsupported": {"constant", "still-allowed"},
           "unproven": {"missing-control", "no-grant", "transport", "ambiguous"}}


def report(results, timing, cleaned):
    if not results.keys() <= set(CAPABILITIES) or not timing.keys() <= {"baseline", "permission", "link"}:
        raise Refused("output")
    for capability, value in results.items():
        if type(value) is not tuple or len(value) != 2 or not all(type(v) is str for v in value):
            raise Refused("output")
        if capability == "provenance" and value == ("unproven", "patient-scope-denied"):
            continue
        if value[1] not in REASONS.get(value[0], ()):
            raise Refused("output")
    if any(type(ms) is not int or not 0 <= ms <= 600_000 for ms in timing.values()):
        raise Refused("output")
    rows = {k: results.get(k, ("unproven", "missing-control")) for k in CAPABILITIES}
    permission = (("supported", "denied"), ("unsupported", "still-allowed"))
    clinical = (("supported", "exact"), ("unsupported", "constant"))
    complete = (cleaned is True and rows["identity"] == ("supported", "distinct")
                and all(rows[key] in clinical for key in CAPABILITIES[1:6])
                and rows["permission"] in permission and rows["link"] == ("supported", "denied")
                and len(timing) == 3)
    return {"complete": complete, "results": rows, "milliseconds": dict(timing)}


def registration():
    """Only the disposable controller registers the public standalone client."""
    return {"application_type": "public", "client_name": "Disposable read assessment",
            "redirect_uris": [ORIGIN + "/callback"],
            "scope": " ".join(["openid", "api:fhir", "launch/patient", *sorted(SCOPES)])}


REGISTRATION = ("registered", "scope-refused", "scope-drift", "rejected", "unavailable")


def registration_result(code, data):
    if not isinstance(data, dict):
        return "unavailable"
    if code in (200, 201) and data.get("client_id"):
        if "scope" in data and (not isinstance(data["scope"], str)
                                or set(data["scope"].split()) != set(registration()["scope"].split())):
            return "scope-drift"
        return "registered"
    if code == 400 and data.get("error") == "invalid_scope":
        return "scope-refused"
    return "rejected" if 400 <= code < 500 else "unavailable"


def verified_issuer(metadata):
    return (isinstance(metadata, dict) and metadata.get("issuer") == ISSUER
            and metadata.get("authorization_endpoint") == ISSUER + "/authorize"
            and metadata.get("token_endpoint") == ISSUER + "/token"
            and metadata.get("registration_endpoint") == ISSUER + "/registration")


def consent_request(client):
    from base64 import urlsafe_b64encode
    from hashlib import sha256
    from secrets import token_urlsafe

    verifier = token_urlsafe(48)
    challenge = urlsafe_b64encode(sha256(verifier.encode()).digest()).decode().rstrip("=")
    return ({"response_type": "code", "client_id": client, "aud": AUDIENCE,
             "redirect_uri": ORIGIN + "/callback", "scope": registration()["scope"],
             "state": token_urlsafe(32), "nonce": token_urlsafe(32),
             "code_challenge": challenge, "code_challenge_method": "S256"}, verifier)


def accept(path):
    if path.split("?")[0] == "/oauth2/default/authorize":
        return "text/html"
    return "application/json" if path.startswith("/oauth2/") else "application/fhir+json"


def login_redirect(status, location):
    path = "/oauth2/default/provider/login"
    if status == 307 and location in (path, ORIGIN + path):
        return "interaction-required"
    return "redirect-unverified"
