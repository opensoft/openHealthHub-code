"""Closed HTTP adapter for the disposable site. No ledger or participant keys."""
from contextvars import ContextVar
from hmac import compare_digest
from http.client import HTTPConnection
from io import BytesIO
import json
import re
from uuid import UUID

from .broker import ScopedChannel

LOGIN = "/api/method/login"
LOGOUT = "/api/method/logout"
SUBMIT = "/api/method/exchange_admin.api.submit"
SCOPE = ContextVar("exchange_scope", default=None)
ALLOWED_HEADERS = {
    "HTTP_HOST", "HTTP_COOKIE", "HTTP_X_FRAPPE_CSRF_TOKEN",
    "HTTP_ACCEPT_ENCODING", "HTTP_ACCEPT", "HTTP_USER_AGENT", "HTTP_CONNECTION",
}
FIELDS = {"review": (), "pause": (), "audit": (), "draft": ("revision",),
          "publish": ("revision", "digest"), "resume": ("revision", "digest"),
          "retry": ("revision", "delivery_id")}


def unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError
    return result


def arguments(data):
    return validate_operation(json.loads(data.decode("utf8"), object_pairs_hook=unique))


def validate_operation(body):
    """Apply the same closed field and value checks before and after Frappe."""
    if type(body) is not dict or type(body.get("operation")) is not str:
        raise ValueError
    fields = FIELDS.get(body["operation"])
    if fields is None or body.keys() != {"operation", *fields}:
        raise ValueError
    if "revision" in body and (type(body["revision"]) is not int or not 0 <= body["revision"] < 2**64):
        raise ValueError
    if "digest" in body and (type(body["digest"]) is not str or not re.fullmatch("[0-9a-f]{64}", body["digest"])):
        raise ValueError
    if "delivery_id" in body:
        key = body["delivery_id"]
        if type(key) is not str or str(UUID(key)) != key:
            raise ValueError
    return body


def after_request(request, response):
    """Expose the framework's own synchronizer token only on successful login."""
    import frappe
    from frappe.sessions import get_csrf_token
    if (SCOPE.get() is not None and request.path == LOGIN and response is not None
            and response.status_code == 200 and frappe.session.user != "Guest"):
        from .screen import identify
        identify(frappe.session.user)
        response.headers["X-Frappe-CSRF-Token"] = get_csrf_token()
        response.headers["Cache-Control"] = "no-store"


def post(binding, path, body):
    from .screen import sending
    sending()
    connection = HTTPConnection("127.0.0.1", binding["port"], timeout=4)
    try:
        connection.request("POST", path, json.dumps({"user": binding["user"], "body": body}),
                           {"Authorization": binding["key"]})
        reply = connection.getresponse()
        if reply.status != 200 or not 0 < int(reply.getheader("Content-Length")) <= 32768:
            raise ValueError
        result = json.loads(reply.read(), object_pairs_hook=unique)
        if type(result) is not list or len(result) != 2 or type(result[0]) is not int:
            raise ValueError
        return result
    finally:
        connection.close()


def channel(frappe, args):
    """Called after framework authentication, inside the actual whitelisted method."""
    scope = SCOPE.get()
    if not scope:
        return None
    expected, approved, current = scope
    login = frappe.session.user
    record = current.get(login)
    request = frappe.request
    saved = frappe.session.data.get("csrf_token")
    if (expected != args or not record or record != approved.get(login)
            or record["user"] != login or login in ("Administrator", "Guest")
            or request.path != SUBMIT or request.method != "POST"
            or request.cookies.get("sid") != frappe.session.sid
            or not saved or not compare_digest(saved, request.headers.get("X-Frappe-CSRF-Token", ""))
            or not frappe.db.get_value("User", login, "enabled", cache=False)):
        return None
    return ScopedChannel(login, record["tenant_id"], record["route_id"],
                         lambda path, body: post(record, path, body))


def read_request(env):
    path = env["PATH_INFO"]
    if (path not in (SUBMIT, LOGIN, LOGOUT) or env["REQUEST_METHOD"] != "POST"
            or env.get("HTTP_HOST") != "127.0.0.1:8080" or env.get("QUERY_STRING")
            or env.get("CONTENT_TYPE") != "application/json"
            or any(k.startswith("HTTP_") and k not in ALLOWED_HEADERS for k in env)):
        raise ValueError
    size = int(env["CONTENT_LENGTH"])
    if not 0 < size <= 2048:
        raise ValueError
    data = env["wsgi.input"].read(size)
    if len(data) != size:
        raise ValueError
    env["wsgi.input"] = BytesIO(data)
    return path, request_body(env, path, data)


def request_body(env, path, data):
    if path == LOGIN:
        body = json.loads(data, object_pairs_hook=unique)
        if (type(body) is not dict or set(body) != {"usr", "pwd"}
                or not all(type(v) is str and v for v in body.values()) or env.get("HTTP_COOKIE")):
            raise ValueError
        return body
    if (not re.fullmatch("sid=[a-zA-Z0-9]+", env.get("HTTP_COOKIE", ""))
            or not env.get("HTTP_X_FRAPPE_CSRF_TOKEN")):
        raise ValueError
    if path == SUBMIT:
        return arguments(data)
    if path != LOGOUT or json.loads(data, object_pairs_hook=unique) != {}:
        raise ValueError
    return {}


def protect(application, config):
    """Constrain this isolated site before Frappe merges or filters arguments."""
    from werkzeug.wrappers import Response

    def handle(env):
        path, body = read_request(env)
        token = SCOPE.set((body, config["approved"], config["current"]))
        try:
            response = Response.from_app(application, env)
            if response.status_code != 200:
                raise ValueError
            if path != SUBMIT:
                response.headers["Cache-Control"] = "no-store"
                return response
            value = response.get_json()
            if type(value) is not dict or value.get("message") is None:
                raise ValueError
            return Response(json.dumps({"message": value["message"]}), content_type="application/json",
                            headers={"Cache-Control": "no-store"})
        finally:
            SCOPE.reset(token)

    def wrapped(env, start):
        try:
            response = handle(env)
        except Exception:
            response = Response(b"", status=403, headers={"Cache-Control": "no-store"})
        return response(env, start)
    from .screen import surface
    return surface(wrapped)
