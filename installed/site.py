"""Run inside one disposable peer bench. No handler accepts arbitrary SQL or a URL."""
from base64 import b64decode
import fcntl
from hashlib import sha256
from importlib import import_module
import json
import os
from pathlib import Path
import secrets
import sys
from unittest.mock import patch

from fixture import DB, check, reply, start_db

sys.path.insert(0, "/home/frappe/peer-packages")
import frappe
from frappe import database
from frappe.installer import _new_site
from frappe.migrate import SiteMigration
from inputs import FACTS, LINK, MAPPING, PACKAGES, verify_package


def token(user, role):
    from frappe.core.doctype.user.user import generate_keys
    if not frappe.db.exists("Role", role):
        frappe.get_doc({"doctype": "Role", "role_name": role, "desk_access": 1}).insert()
    doc = frappe.get_doc({"doctype": "User", "email": user, "first_name": "Synthetic", "enabled": 1,
                              "send_welcome_email": 0, "user_type": "System User"}).insert()
    doc.add_roles(role)
    if role == "Synthetic practice":
        doc.add_roles("OpenPractice Test Biller")
    keys = generate_keys(user)
    return keys["api_key"] + ":" + keys["api_secret"]


def connect(site):
    frappe.destroy()
    frappe.init(site=site)
    frappe.connect()


def install(site, app):
    root = start_db()
    os.chdir("sites")
    Path("apps.txt").write_text(f"frappe\n{app}\n")
    Path("common_site_config.json").write_text(json.dumps({
        "redis_cache": "redis://127.0.0.1:6379/0", "redis_queue": "redis://127.0.0.1:6379/1",
        "redis_socketio": "redis://127.0.0.1:6379/2", "pause_scheduler": 1, "mute_emails": 1,
        "enable_telemetry": 0, "disable_error_snapshot": 1, "disable_change_log": 1}))
    check(frappe.__version__ == "15.128.0")
    frappe.init(site=site, new_site=True)
    # The private staged scripts directory is outside the site web root.
    defaults = Path(__file__).with_name("import-" + secrets.token_hex(16) + ".cnf")
    get_command = database.get_command

    def private_import(*args, **kw):
        password = kw.pop("password")
        binary, flags, name = get_command(*args, password=None, **kw)
        defaults.write_text("[client]\npassword=" + password + "\n")
        return binary, ["--defaults-extra-file=" + str(defaults), *flags], name

    try:
        with patch.object(database, "get_command", private_import):
            _new_site(db_name="db"+secrets.token_hex(9), site=site, db_type="mariadb",
                      db_socket=DB, db_root_password=root, db_password=secrets.token_hex(24),
                      admin_password=secrets.token_urlsafe(32), install_apps=[app])
    finally:
        defaults.unlink(missing_ok=True)
    connect(site)
    check(frappe.get_installed_apps() == ["frappe", app])
    check(not tables())


def tables():
    rows = frappe.db.sql("""SELECT table_name,engine,table_collation
        FROM information_schema.tables WHERE table_schema=DATABASE()
        AND LEFT(table_name,4)='ehr_'""")
    check(all(row[1:] == ("InnoDB", "ascii_bin") for row in rows))
    return {row[0] for row in rows}


def witness(proof, current):
    fd = os.memfd_create("current", os.MFD_ALLOW_SEALING)
    try:
        blob = json.dumps(proof).encode()
        check(os.write(fd, blob) == len(blob))
        flags = fcntl.F_SEAL_SEAL | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_GROW | fcntl.F_SEAL_WRITE
        fcntl.fcntl(fd, fcntl.F_ADD_SEALS, flags)
        check(fcntl.fcntl(fd, fcntl.F_GET_SEALS) == flags)
        os.dup2(fd, current, inheritable=False)
    finally:
        os.close(fd)


class Peer:
    def __init__(self, boot):
        self.role = role = boot["role"]
        self.app = app = "open_" + role
        self.site = boot["site"]
        sources = (app, "claimlab") if role == "practice" else (app,)
        folder = Path(__file__).parent
        verify_package(role, {str(p.relative_to(folder)): p.read_bytes() for name in sources
                              for p in (folder/name).rglob("*") if p.is_file()})
        install(self.site, app)
        self.version = import_module(app).__version__
        self.gate = self.module("ehr_admission")
        self.current = os.open("/dev/null", os.O_RDONLY)
        self.actor = secrets.token_hex(12)+"@example.invalid"
        self.user = secrets.token_hex(12)+"@example.invalid"
        self.integration = token(self.user, "Synthetic integration")
        self.operator = token(self.actor, "Synthetic "+role)
        frappe.db.commit()
        self.path = Path(self.site) / "site_config.json"
        self.cfg = dict(boot["cfg"], operator_role="Synthetic "+role, local_site=self.site,
                        peer_site=boot["peer"], role=role, integration_user=self.user,
                        operators={self.actor: secrets.token_hex(16)}, link_operators=[self.actor],
                        origin="http://127.0.0.1:17813", patient_link_pin=LINK,
                        current_record="/proc/self/fd/"+str(self.current),
                        links={boot["uid"]: {"encounters": boot["encounters"],
                                                "patient": boot["patient"],
                                                "subscriber": boot["subscriber"],
                                                "billing_access": "active"}})
        self.uid = boot["uid"]
        self.mapping_key = boot["mapping_key"]

    def module(self, name):
        return import_module(self.app+"."+name)

    def configure(self):
        config = json.loads(self.path.read_text())
        check(not config.get("open_practice_novitas_test") and not config.get("open_practice_practicelab"))
        config["ehr_exchange"] = self.cfg
        self.path.write_text(json.dumps(config))
        connect(self.site)
        check(frappe.conf.ehr_exchange == self.cfg)

    def migrate(self, peer_token):
        self.cfg["peer_token"] = peer_token
        self.configure()
        frappe.destroy()
        SiteMigration(skip_search_index=True).run(self.site)
        connect(self.site)
        store = self.module("ehr_store")
        expected = {"ehr_"+k for k in {*store._TABLES, *store._EXTRA}}
        check(tables() == expected and len(expected) == 23)
        check(frappe.db.sql("SHOW COLUMNS FROM ehr_revoked LIKE 'effective_end'"))
        check(frappe.get_installed_apps() == ["frappe", self.app])
        check(not frappe.db.sql("SELECT 1 FROM ehr_control"))
        frappe.db.rollback()

    def stage(self, proof, published):
        if published:
            witness(proof, self.current)
        self.gate.install(proof)
        frappe.db.commit()
        return True

    def inventory(self):
        gate = self.gate.locked(self.cfg)
        gate.current()
        check(gate.phase == "retired" and gate.version() == "2.0")
        check(self.module("ehr_wire").PINS["2.0"] == FACTS)
        check(self.module("ehr_links").PIN == LINK)
        check(frappe.db.sql("SELECT COUNT(*) FROM ehr_audit")[0][0] == 4)
        for name in ("events", "outbox", "receipts", "deliveries"):
            check(not frappe.db.sql("SELECT 1 FROM ehr_" + name))
        channel = self.module("ehr_transport").channel(self.cfg, self.uid, "2.0", dispatching=True)
        check(channel.authorize() == "active" and channel.pin == FACTS)
        redis = frappe.cache.info()["run_id"]
        db = frappe.db.sql("SELECT DATABASE()")[0][0]
        frappe.db.rollback()
        signers = {role+"_signer": sha256(b64decode(value, validate=True)).hexdigest()
                   for role, value in self.cfg["approvers"].items()}
        return dict(role=self.role, app=self.app, version=self.version, **signers,
                    mapping_key=sha256(bytes.fromhex(self.mapping_key)).hexdigest(), site=self.site,
                    tenant=self.cfg["tenant"], pair=self.gate.pair_id(self.cfg),
                    token=sha256(self.integration.encode()).hexdigest(), ledger=db,
                    key=sha256(bytes.fromhex(self.cfg["transport_key"])).hexdigest(),
                    scope=channel.scope, link_key=sha256(bytes.fromhex(self.cfg["link_key"])).hexdigest(),
                    redis=redis, tables=len(tables()), retired=True, digest=PACKAGES[self.role],
                    link=self.uid, facts=FACTS, link_pin=LINK, mapping=MAPPING,
                    **{key: os.readlink("/proc/self/ns/"+ns) for key, ns in
                       (("network", "net"), ("pid", "pid"), ("mount", "mnt"), ("ipc", "ipc"))})

    def authority(self, binding, *, historical=False):
        cfg = self.cfg
        if (cfg != json.loads(self.path.read_text())["ehr_exchange"]
                or (cfg["tenant"], cfg["chart"], cfg["practice"], self.uid, "billing",
                    FACTS, LINK, MAPPING) !=
                   tuple(binding[k] for k in ("tenant_id", "source_id", "destination_id",
                         "link_id", "purpose", "facts_pin", "link_pin", "mapping_pin"))):
            return False
        frappe.db.rollback()
        try:
            frappe.db.sql("START TRANSACTION READ ONLY")
            pair = self.gate.pair_id(cfg)
            witness_record = self.gate.witness(cfg)
            revision = self.module("ehr_history").fingerprint(witness_record)
            rows = frappe.db.sql("SELECT revision,record_json FROM ehr_control WHERE pair=%s", (pair,))
            if (len(rows) != 1 or rows[0][0] != revision or json.loads(rows[0][1]) != witness_record
                    or witness_record["phase"] != "retired"
                    or frappe.db.sql("SELECT 1 FROM ehr_staged WHERE pair=%s", (pair,))):
                return False
            channel = self.module("ehr_transport").channel(cfg, self.uid, "2.0", dispatching=True)
            if historical and not frappe.db.sql(
                    "SELECT 1 FROM ehr_revoked WHERE pair=%s AND uid=%s", (pair, self.uid)):
                return False
            expected = "revoked" if historical else "active"
            return channel.pin == FACTS and channel.authorize() == expected
        finally:
            frappe.db.rollback()

    def handle(self, action, data):
        if action == "authority":
            return self.authority(**data)
        if action == "migrate":
            self.migrate(**data)
            return True
        if action == "stage":
            return self.stage(**data)
        if action == "inventory":
            return self.inventory()
        if action == "serve":
            from committed import Transactions
            self.transactions = Transactions(self)
            return True
        return self.transactions.handle(action, data)


def main():
    try:
        peer = Peer(json.loads(sys.stdin.readline()))
        reply({"integration": peer.integration})
        for line in sys.stdin:
            command = json.loads(line)
            if command == {"action": "supervise"}:
                from guarded import supervise
                supervise(peer)
                return
            reply(peer.handle(command.pop("action"), command))
    except BaseException as error:
        trace = error.__traceback__
        frames = []
        while trace:
            path = Path(trace.tb_frame.f_code.co_filename)
            if path.name in ("site.py", "committed.py", "siteio.py", "fresh.py", "ended.py") and path.parent == Path(__file__).parent:
                frames.append((path.stem, trace.tb_lineno))
            trace = trace.tb_next
        name, line = frames[-1] if frames else ("site", 0)
        reply({"fault": line, "file": name})
        raise SystemExit(1)


if __name__ == "__main__":
    main()
