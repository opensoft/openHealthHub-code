"""Synthetic patient client. State, credentials and source responses stay inside the run."""
from dataclasses import dataclass, field
from enum import Enum
from html.parser import HTMLParser
from http.cookiejar import CookieJar
from http.client import HTTPSConnection
import json
import re
from secrets import token_hex
import time
from urllib.parse import parse_qs, urlencode, urlsplit
from urllib.request import Request

import assess

BASE = "/oauth2/default"
FHIR = "/apis/default/fhir/"
GET = {BASE + path for path in ("/authorize", "/provider/login", "/scope-authorize-confirm",
                               "/.well-known/openid-configuration")} | {FHIR + "metadata"}
LOGIN = "/login"
DECISION = "/device/code"
POST = {BASE + path for path in ("/registration", LOGIN, DECISION, "/token")}
CALLBACK = assess.ORIGIN + "/callback"
CATEGORIES = {
    "http://hl7.org/fhir/us/core/CodeSystem/condition-category|health-concern",
    "http://terminology.hl7.org/CodeSystem/condition-category|encounter-diagnosis",
    "http://terminology.hl7.org/CodeSystem/condition-category|problem-list-item",
}
CATEGORY_FIELD = "grant[patient-Condition][categories][]"
EXPECTED = frozenset(assess.registration()["scope"].split())


def require(condition, stage):
    if not condition:
        raise assess.Refused(stage)


def decode(body):
    def unique(pairs):
        obj = dict(pairs)
        require(len(obj) == len(pairs), "reference")
        return obj

    try:
        return json.loads(body, object_pairs_hook=unique)
    except (json.JSONDecodeError, UnicodeError, RecursionError):
        raise assess.Refused("reference") from None


def paths(person):
    ids = person["patient"], person["visit"], person["assertion"]
    require(all(assess.valid(key) for key in ids)
            and assess.valid("Condition-PSK-" + ids[2]), "reference")
    return {FHIR + "Patient/" + ids[0], FHIR + "Encounter/" + ids[1],
            FHIR + "Condition/" + ids[2], FHIR + "Provenance/Condition-PSK-" + ids[2]}


def allowed_read(path, allowed):
    return path in allowed and re.fullmatch(
        r"/apis/default/fhir/(Patient|Encounter|Condition|Provenance)/[A-Za-z0-9.-]{1,64}", path) is not None


def histories(rows):
    require(len(rows) == 2 and all(assess.valid(x) for row in rows for x in row)
            and len({p for p, _ in rows}) == len({v for _, v in rows}) == 2, "histories")


def callback(location, state, deny=False):
    # This is the client redirect. Never fetch it or forward a code to another origin.
    path, _, query = location.partition("?")
    require(path == CALLBACK and "#" not in location and state, "callback")
    try:
        params = parse_qs(query, keep_blank_values=True, strict_parsing=True, max_num_fields=10)
    except ValueError:
        raise assess.Refused("callback") from None
    require(params.get("state") == [state] and all(len(v) == 1 for v in params.values())
            and params.get("iss", [assess.ISSUER]) == [assess.ISSUER], "callback")
    if deny:
        require(params.get("error") == ["access_denied"] and "code" not in params, "denial")
        return None
    require("error" not in params and params.get("code", [""])[0], "approval")
    return params["code"][0]


class Form(HTMLParser):
    def __init__(self, html, path):
        super().__init__()
        self.inputs = []
        self.buttons = set()
        self.active = self.found = False
        self.feed(html)
        self.close()
        require(self.found and not self.active, "form")
        require(self.action in (BASE + path, assess.ISSUER + path), "action")
        tokens = [value for name, value in self.inputs if name == "csrf_token_form"]
        require(len(tokens) == 1 and tokens[0], "form-token")
        self.csrf = tokens[0]

    def handle_starttag(self, tag, attrs):
        fields = dict(attrs)
        if tag == "form":
            require(not self.active, "form")
            if fields.get("id") == "userLogin":
                require(not self.found and fields.get("method", "").lower() == "post", "form")
                self.active = self.found = True
                self.action = fields.get("action")
        elif self.active and "disabled" not in fields:
            name, value = fields.get("name"), fields.get("value")
            if tag == "button":
                self.buttons.add((name, value))
            if tag == "input" and name and (fields.get("type") == "hidden" or "checked" in fields):
                self.inputs.append((name, value))

    def handle_endtag(self, tag):
        if tag == "form":
            self.active = False


def login_form(html, user, password, email):
    form = Form(html, LOGIN)
    require(("user_role", "portal-api") in form.buttons, "patient-login")
    return {"csrf_token_form": form.csrf, "username": user, "password": password,
            "email": email, "user_role": "portal-api"}


def consent_form(html, deny):
    form = Form(html, DECISION)
    action = "deny" if deny else "proceed"
    require((action, "1") in form.buttons, "consent-button")
    data = {"csrf_token_form": form.csrf, action: "1"}
    if deny:
        return data
    scopes = set()
    for name, value in form.inputs:
        if name == "csrf_token_form":
            continue
        if name == CATEGORY_FIELD:
            choices = data.setdefault(name, [])
            require(value in CATEGORIES and value not in choices, "scope-extra")
            choices.append(value)
            continue
        card = re.fullmatch(r"grant\[patient-([A-Za-z]+)\]\[actions\]\[\]", name)
        if card and value == "r":
            scope = "patient/" + card[1] + ".r"
        else:
            require(name == f"scope[{value}]", "scope-field")
            scope = value
        require(scope in EXPECTED and scope not in scopes, "scope-extra")
        scopes.add(scope)
        data[name] = value
    if CATEGORY_FIELD in data:
        require(set(data[CATEGORY_FIELD]) == CATEGORIES
                and "grant[patient-Condition][actions][]" in data, "scope-missing")
    require(scopes == EXPECTED, "scope-missing")
    return data


@dataclass(frozen=True)
class Grant:
    subject: str
    bearer: str = field(repr=False)
    deadline: float


def grant(data, expected):
    require(isinstance(data, dict) and assess.valid(expected) and data.get("patient") == expected,
            "patient-mismatch")
    # 8.6.0 OEIdTokenResponse omits api:* in its public scope field.
    # ScopeRepository may include the protocol nonce marker. Neither is a clinical scope.
    require("refresh_token" not in data, "unexpected-refresh")
    require(isinstance(data.get("scope"), str), "scope-absent")
    scopes = set(data["scope"].split())
    require(scopes <= EXPECTED | {"nonce"}, "scope-additional")
    require(assess.SCOPES <= scopes, "clinical-missing")
    require(EXPECTED - {"api:fhir"} <= scopes, "scope-context")
    require(str(data.get("token_type")).lower() == "bearer"
            and type(data.get("expires_in")) is int and data["expires_in"] > 0
            and isinstance(data.get("access_token"), str)
            and re.fullmatch(r"[A-Za-z0-9._~+/=-]+", data["access_token"]), "grant")
    return Grant(expected, data["access_token"], time.monotonic() + data["expires_in"])


class Provenance(Enum):
    SCOPE_DENIED = "patient-scope-denied"


class Reader:
    def __init__(self, token, transport, *, encounter=None, assertion=None):
        self.assertion = assertion
        self.encounter = encounter
        self.token = token
        self.transport = transport
        self.binding = assess.Binding(assess.RELEASE, assess.ISSUER, assess.AUDIENCE,
                                      token.subject, token_hex(16), assess.SCOPES)
        self.active = True
        self.provenance_refusals = 0

    def current(self):
        if self.active and time.monotonic() < self.token.deadline:
            return self.binding

    def end(self):
        self.active = False

    def measure_link_loss(self):
        # Hold an actual observation, end the link and repeat the use-time check.
        observed = self.read("Patient", self.token.subject)
        started = time.monotonic_ns()
        self.end()
        try:
            assess.check(self.binding, self.current)
        except assess.Refused as exc:
            require(str(exc) == "binding", "control")
            del observed
            return (time.monotonic_ns() - started) // 1_000_000
        raise assess.Refused("control")

    def permission(self):
        """Discard the payload. This decision never returns a usable resource."""
        assess.check(self.binding, self.current)
        key = self.binding.subject
        status, body, _ = self.transport("GET", FHIR + "Patient/" + key, bearer=self.token.bearer)
        assess.check(self.binding, self.current)
        if status in (401, 403):
            return "denied"
        require(status == 200, "permission")
        require(assess.belongs(decode(body), "Patient", key, key, None), "reference")
        return "allowed"

    def probe(self):
        """Compare a known assertion to a *non-versioned* target only as negative evidence."""
        def get(url):
            require(url.startswith(assess.AUDIENCE + "/"), "audience")
            status, body, _ = self.transport("GET", urlsplit(url).path, bearer=self.token.bearer)
            if status == 400 and "/Provenance/" in url:
                denied = "Patient-scoped access to this resource is not permitted."
                require(decode(body) == {"validationErrors": {"patient": denied}}, "provenance")
                return Provenance.SCOPE_DENIED
            require(status == 200, "condition" if "/Condition/" in url else "provenance")
            row = decode(body)
            require(isinstance(row, dict), "reference")
            return row

        condition = assess.observe(self.binding, self.current, get,
                                   "Condition", self.assertion, self.encounter)
        key = "Condition-PSK-" + self.assertion
        require(assess.valid(key), "reference")
        assess.check(self.binding, self.current)
        source = get(assess.AUDIENCE + "/Provenance/" + key)
        assess.check(self.binding, self.current)
        if source is Provenance.SCOPE_DENIED:
            # Count only an exact refusal after rechecking this patient's binding.
            self.provenance_refusals += 1
            return condition, source
        require(assess.belongs(source, "Provenance", key, self.binding.subject,
                               "Condition/" + self.assertion), "reference")
        return condition, source

    def read(self, kind, key):
        require((kind == "Patient" and key == self.binding.subject)
                or (kind == "Encounter" and assess.valid(self.encounter) and key == self.encounter),
                "reference")

        def get(url):
            require(url.startswith(assess.AUDIENCE + "/"), "audience")
            status, body, _ = self.transport("GET", urlsplit(url).path, bearer=self.token.bearer)
            require(status == 200, "patient-read" if kind == "Patient" else "visit-read")
            return decode(body)
        return assess.observe(self.binding, self.current, get, kind, key)


def read_body(response):
    """A bounded HTTPResponse.read may return a short body without an exception."""
    declared = response.length  # http.client decrements the remaining length on read.
    raw = response.read(2_000_001)
    require(len(raw) <= 2_000_000, "oversize")
    require(declared is None or len(raw) == declared, "transport")
    return raw


def prepare_request(method, path, data, bearer, paths, interactive):
    login = method == "GET" and (path in GET or path.startswith(BASE + "/authorize?"))
    submit = method == "POST" and path in POST
    resource = method == "GET" and allowed_read(path, paths)
    require((login or submit or resource) and (not bearer or resource), "destination")
    require(not (resource and interactive), "separation")
    headers = {"Accept": "text/html" if interactive else assess.accept(path)}
    if bearer:
        headers["Authorization"] = "Bearer " + bearer
    body = None
    if submit:
        if path == BASE + "/registration":
            headers["Content-Type"] = "application/json"
            body = json.dumps(data).encode()
        else:
            headers["Content-Type"] = "application/x-www-form-urlencoded"
            body = urlencode(data, doseq=True).encode()
    return Request(assess.ORIGIN + path, data=body, headers=headers, method=method)


def transport(trust, paths, *, interactive=False):
    # Cookie custody is per synthetic browser. Resource reads use a separate, cookieless client.
    jar = CookieJar() if interactive else None

    def send(method, path, data=None, *, bearer=None):
        request = prepare_request(method, path, data, bearer, paths, interactive)
        if jar is not None:
            jar.add_cookie_header(request)
        client = HTTPSConnection("127.0.0.1", 9443, context=trust, timeout=20)
        try:
            client.request(method, path, body=request.data, headers=dict(request.header_items()))
            response = client.getresponse()
            raw = read_body(response)
            if jar is not None:
                jar.extract_cookies(response, request)
            return response.status, raw, response.getheader("Location", "")
        finally:
            client.close()
    return send


def authorize(trust, client, person, deny=False):
    browser = transport(trust, set(), interactive=True)
    request, verifier = assess.consent_request(client)
    status, _, location = browser("GET", BASE + "/authorize?" + urlencode(request))
    require(assess.login_redirect(status, location) == "interaction-required", "start")
    status, html, _ = browser("GET", BASE + "/provider/login")
    require(status == 200, "login-page")
    form = login_form(html.decode(), person["login"], person["password"], person["email"])
    status, _, location = browser("POST", BASE + LOGIN, form)
    confirm = BASE + "/scope-authorize-confirm"
    require(status in (302, 303, 307) and location in (confirm, assess.ORIGIN + confirm), "login")
    status, html, _ = browser("GET", confirm)
    require(status == 200, "consent-page")
    fields = consent_form(html.decode(), deny)
    status, _, location = browser("POST", BASE + DECISION, fields)
    require(status in (302, 303, 307), "decision")
    code = callback(location, request["state"], deny)
    if deny:
        return None
    exchange = {"grant_type": "authorization_code", "client_id": client, "code": code,
                "redirect_uri": CALLBACK, "code_verifier": verifier}
    status, body, _ = transport(trust, set())("POST", BASE + "/token", exchange)
    require(status == 200, "exchange")
    return grant(decode(body), person["patient"])
