"""Disposable site fixture. Only the trusted launcher can operate the control pipe."""
import contextlib
import io
import json
import os
from pathlib import Path
import secrets
import subprocess as sp
import sys
import time
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
SITE = "session.localhost"
DB = "/tmp/maria.sock"
WIRE = os.fdopen(os.dup(1), 'w')
os.dup2(2, 1)
PYTHON = sys.executable


def check(value):
    if not value:
        raise RuntimeError("site check")


def reply(data):
    print(json.dumps(data), file=WIRE, flush=True)


def sql(text):
    sp.run(["mariadb", "--no-defaults", "--socket=" + DB, "-uroot"], input=text.encode(),
           check=True, stdout=sp.DEVNULL, timeout=20)


def start_db():
    sp.run([PYTHON, "-IB", str(HERE / "retention.py")], check=True)
    for name in ("sites", "logs"):
        p = Path(name).resolve()
        check(not list(p.iterdir()) and any(line.split()[1:3] == [str(p), "tmpfs"]
              for line in Path("/proc/mounts").read_text().splitlines()))
    sp.run(["mariadb-install-db", "--no-defaults", "--datadir=/tmp/db",
            "--auth-root-authentication-method=normal", "--skip-test-db"], check=True)
    db = sp.Popen(["mariadbd", "--no-defaults", "--datadir=/tmp/db", "--socket="+DB,
                   "--skip-networking", "--pid-file=/tmp/db.pid", "--innodb-buffer-pool-size=96M",
                   "--character-set-server=utf8mb4", "--collation-server=utf8mb4_unicode_ci"],
                  stdin=sp.DEVNULL)
    redis = sp.Popen(["redis-server", "--bind", "127.0.0.1", "--dir", "/tmp",
                      "--save", "", "--appendonly", "no"], stdin=sp.DEVNULL)
    for _ in range(150):
        check(db.poll() is None and redis.poll() is None)
        if Path(DB).exists():
            try:
                sql("SELECT 1")
                break
            except sp.CalledProcessError:
                pass
        time.sleep(.1)
    root = secrets.token_hex(24)
    sql("ALTER USER 'root'@'localhost' IDENTIFIED BY '" + root + "'")
    return root


def install():
    root = start_db()
    os.chdir("sites")
    Path("apps.txt").write_text("frappe\nexchange_admin\n")
    Path("common_site_config.json").write_text(json.dumps({
        "redis_cache": "redis://127.0.0.1:6379/0", "redis_queue": "redis://127.0.0.1:6379/1",
        "redis_socketio": "redis://127.0.0.1:6379/2", "pause_scheduler": 1, "mute_emails": 1,
        "enable_telemetry": 0, "disable_error_snapshot": 1, "disable_change_log": 1}))
    import frappe
    import frappe.database as manager
    from frappe.installer import _new_site
    check(frappe.__version__ == "15.128.0")
    frappe.init(site=SITE, new_site=True)
    get_command = manager.get_command
    defaults = Path("/tmp/import.cnf")

    def private_import(*args, **kw):
        password = kw.pop("password")
        binary, flags, name = get_command(*args, password=None, **kw)
        defaults.write_text("[client]\npassword=" + password + "\n")
        return binary, ["--defaults-extra-file=" + str(defaults), *flags], name

    try:
        with patch.object(manager, "get_command", private_import):
            _new_site(db_name="session_fixture", site=SITE, db_type="mariadb", db_socket=DB,
                      db_root_password=root, admin_password=secrets.token_urlsafe(32),
                      db_password=secrets.token_hex(24), install_apps=["exchange_admin"])
    finally:
        defaults.unlink(missing_ok=True)
    frappe.destroy()
    frappe.init(site=SITE)
    frappe.connect()
    check(frappe.get_installed_apps() == ["frappe", "exchange_admin"])
    for n in range(5):
        frappe.get_doc(dict(doctype="User", email=f"user{n}@example.invalid", first_name=f"Actor{n}",
            enabled=1, send_welcome_email=0, new_password=secrets.token_urlsafe(24)+"a1!")).insert()
    frappe.db.commit()


def serve():
    from werkzeug.serving import make_server, WSGIRequestHandler
    import frappe.app
    frappe.app._site = SITE
    from frappe.app import application
    config = json.loads(sys.stdin.readline())
    if (HERE / "exchange_admin/session.py").exists():
        from exchange_admin.session import protect
        application = protect(application, config)

    class Silent(WSGIRequestHandler):
        def log(self, *args):
            pass

    server = make_server("127.0.0.1", 8080, application, threaded=True, request_handler=Silent)
    reply("ready")
    server.serve_forever()


def control():
    import frappe
    from frappe.utils.password import update_password
    server = None
    config = {}
    editor = "user0@example.invalid"
    for line in sys.stdin:
        command = json.loads(line)
        action = command["action"]
        faults = ("missing", "wrong_user", "wrong_tenant", "wrong_route", "wrong_run", "restore")
        if action in ("reset", "stop", *faults):
            if server:
                server.terminate()
                server.wait(timeout=5)
                server = None
        if action == "reset":
            config = command["users"]
            for user in config:
                frappe.db.set_value("User", user, "enabled", 1)
                update_password(user, command["password"])
            frappe.db.sql("DELETE FROM tabSessions")
            frappe.db.commit()
            frappe.cache.delete_keys("session")
            frappe.clear_cache()
        elif action == "disable":
            frappe.db.set_value("User", editor, "enabled", 0)
            frappe.db.commit()
        elif action == "expire":
            sid = frappe.db.get_value("Sessions", {"user":editor}, "sid")
            check(sid)
            frappe.cache.hdel("session", sid)
            frappe.db.sql("UPDATE tabSessions SET lastupdate='2001-01-01' WHERE sid=%s", sid)
            frappe.db.commit()
        elif action == "inspect":
            check(not frappe.db.count("Error Log"))
            for root in (Path("../logs"), Path(SITE)):
                for p in root.rglob("*"):
                    if p.is_file():
                        check(b"synthetic-rejected-argument" not in p.read_bytes())
        elif action not in ("stop", "start", *faults):
            raise ValueError("unsupported control")
        if action in ("reset", "start", *faults):
            current = {name: dict(record) for name, record in config.items()}
            if action == "missing":
                current.pop(editor)
            elif action.startswith("wrong_"):
                field = {"wrong_user":"user", "wrong_tenant":"tenant_id",
                         "wrong_route":"route_id", "wrong_run":"key"}[action]
                current[editor][field] = "mismatch"
            server = sp.Popen([PYTHON, "-IBu", str(__file__), "serve"],
                              stdin=sp.PIPE, stdout=sp.PIPE)
            server.stdin.write(json.dumps({"approved": config, "current": current}).encode()+b"\n")
            server.stdin.close()
            check(json.loads(server.stdout.readline()) == "ready")
        reply("ok")


def main():
    try:
        if sys.argv[-1] == "serve":
            sys.path.insert(0, str(HERE))
            serve()
        else:
            install()
            reply("installed")
            control()
    except BaseException as error:
        tb = error.__traceback__
        frames = []
        while tb:
            frames.append(Path(tb.tb_frame.f_code.co_filename).name + "@" + str(tb.tb_lineno))
            tb = tb.tb_next
        reply(" ".join([type(error).__name__, *frames[-9:]]))
        raise SystemExit(1)


if __name__ == "__main__":
    main()
