"""Fixed-origin browser facade for the isolated installed app."""
from contextvars import ContextVar
from http.cookies import SimpleCookie
from pathlib import Path
from urllib.parse import urlunsplit
import json
import re

from . import session

HOST = "127.0.0.1:8080"
PREFIX = "/screen"
LOGIN, LOGOUT, SUBMIT = (PREFIX + "/" + name for name in ("login", "logout", "submit"))
ENDPOINTS = {LOGIN: session.LOGIN, LOGOUT: session.LOGOUT, SUBMIT: session.SUBMIT}
ASSETS = {PREFIX: ("screen.html", "text/html"), PREFIX + ".css": ("screen.css", "text/css"),
          PREFIX + ".js": ("screen.js", "application/javascript")}
ROLES = {"editor", "operator", "approver", "auditor"}
BROWSER = ContextVar("screen_request", default=None)
CSRF_HEADER = "X-Frappe-CSRF-Token"
META = {"HTTP_SEC_FETCH_MODE": "same-origin",
        "HTTP_SEC_FETCH_SITE": "same-origin", "HTTP_SEC_FETCH_DEST": "empty"}
OPTIONAL = {"HTTP_ACCEPT_LANGUAGE", "HTTP_SEC_CH_UA", "HTTP_SEC_CH_UA_MOBILE",
            "HTTP_SEC_CH_UA_PLATFORM", "HTTP_PRIORITY", "HTTP_CACHE_CONTROL", "HTTP_PRAGMA"}
ALLOWED = session.ALLOWED_HEADERS | set(META) | OPTIONAL | {"HTTP_ORIGIN"}


def mapped_role(user, approved, current):
    row = current.get(user)
    if (row and row == approved.get(user) and row.get("user") == user
            and user not in ("Administrator", "Guest") and row.get("role") in ROLES):
        return row["role"]
    return None


def identify(user):
    request = BROWSER.get()
    if request is not None:
        _, approved, current = session.SCOPE.get()
        request["role"] = mapped_role(user, approved, current)


def sending():
    request = BROWSER.get()
    if request is not None:
        request["sent"] = True


def validate_target(env):
    path = env["PATH_INFO"]
    if (env.get("HTTP_HOST") != HOST or env.get("QUERY_STRING")
            or any(env.get(key, path) != path for key in ("REQUEST_URI", "RAW_URI"))):
        raise ValueError
    return path


def adapt(env):
    path = validate_target(env)
    # This fixed, unproxied loopback fixture is the only permitted transport.
    scheme = env.get("wsgi.url_scheme")
    if (env.get("REMOTE_ADDR") != "127.0.0.1" or scheme != "http"
            or env.get("HTTP_ORIGIN") != urlunsplit((scheme, HOST, "", "", ""))):
        raise ValueError
    if (path not in ENDPOINTS or env.get("REQUEST_METHOD") != "POST"
            or env.get("CONTENT_TYPE") != "application/json"
            or any(env.get(k) != v for k, v in META.items())
            or any(k.startswith("HTTP_") and k not in ALLOWED for k in env)):
        raise ValueError
    sid = env.get("HTTP_COOKIE", "")
    if sid and not re.fullmatch("sid=[a-zA-Z0-9]+", sid):
        raise ValueError
    if path != LOGIN and (not sid or not env.get("HTTP_X_FRAPPE_CSRF_TOKEN")):
        raise ValueError
    if path == LOGIN and "HTTP_X_FRAPPE_CSRF_TOKEN" in env:
        raise ValueError
    # A new password login always starts as a guest, including after a reload.
    clean = {k: v for k, v in env.items() if k != "HTTP_ORIGIN" and k not in META and k not in OPTIONAL}
    if path == LOGIN:
        clean.pop("HTTP_COOKIE", None)
    for key in ("PATH_INFO", "REQUEST_URI", "RAW_URI"):
        clean[key] = ENDPOINTS[path]
    return clean


def secure(response):
    response.headers.update({
        "Cache-Control": "no-store",
        "Content-Security-Policy": ("default-src 'none'; connect-src 'self'; script-src 'self'; "
                                    "style-src 'self'; img-src data:; frame-ancestors 'none'; "
                                    "base-uri 'none'; form-action 'none'"),
        "Referrer-Policy": "no-referrer", "X-Content-Type-Options": "nosniff",
        "Cross-Origin-Resource-Policy": "same-origin",
    })
    return response


def login_result(reply, role):
    from werkzeug.wrappers import Response
    tokens = reply.headers.getlist(CSRF_HEADER)
    cookies = []
    for header in reply.headers.getlist("Set-Cookie"):
        parsed = SimpleCookie()
        parsed.load(header)
        if "sid" in parsed:
            cookies.append(parsed["sid"].value)
    if (role not in ROLES or len(tokens) != 1 or not tokens[0] or len(cookies) != 1
            or cookies[0] == "Guest" or not re.fullmatch("[a-zA-Z0-9]+", cookies[0])):
        raise ValueError
    response = Response(json.dumps({"role": role}), content_type="application/json")
    response.headers[CSRF_HEADER] = tokens[0]
    response.set_cookie("sid", cookies[0], path=PREFIX, secure=True, httponly=True, samesite="Strict")
    return response


def delegate(client, env):
    from werkzeug.wrappers import Response
    path = env["PATH_INFO"]
    inner = adapt(env)
    tracked = {}
    saved = BROWSER.set(tracked)
    try:
        reply = Response.from_app(client, inner)
        if reply.status_code != 200:
            # Pre-dispatch denial is distinguishable from an unconfirmed management outcome.
            return Response(b"", status=409 if tracked.get("sent") else 403)
        if path == LOGIN:
            return login_result(reply, tracked.get("role"))
        if path == LOGOUT:
            response = Response(b"", status=204)
            response.delete_cookie("sid", path=PREFIX, secure=True, httponly=True, samesite="Strict")
            return response
        return reply
    finally:
        BROWSER.reset(saved)


def surface(client):
    from werkzeug.wrappers import Response

    def handle(env, start):
        if not env.get("PATH_INFO", "").startswith(PREFIX):
            return client(env, start)
        try:
            path = validate_target(env)
            if path in ASSETS and env["REQUEST_METHOD"] == "GET":
                name, mime = ASSETS[path]
                response = Response(Path(__file__).with_name(name).read_bytes(), mimetype=mime)
            else:
                response = delegate(client, env)
        except Exception:
            response = Response(b"", status=403)
        return secure(response)(env, start)
    return handle
