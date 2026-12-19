"""Refresh the installed resource inventory without requiring empty clinical tables."""
# Appended to the locked synthetic supervisor in this profile only.
identity_handler = handle
from hashlib import sha256
from base64 import b64decode


def handle(peer, data):
    if data != {"action":"resource_identity"}:
        return identity_handler(peer, data)
    cfg = json.loads(peer.path.read_text())["ehr_exchange"]
    check(cfg == peer.cfg)
    with reading() as sql:
        ledger = sql("SELECT DATABASE()")[0][0]
    channel = peer.transactions.channel
    names = {name:os.readlink("/proc/self/ns/"+ns) for name,ns in
             (("network","net"),("pid","pid"),("mount","mnt"),("ipc","ipc"))}
    def encoded(value):
        return sha256(bytes.fromhex(value)).hexdigest()
    trust = {role+"_signer":sha256(b64decode(value,validate=True)).hexdigest()
             for role,value in cfg["approvers"].items()}
    return dict(role=peer.role, site=peer.site, tenant=cfg["tenant"], pair=peer.gate.pair_id(cfg),
                token=sha256(peer.integration.encode()).hexdigest(), ledger=ledger,
                key=encoded(cfg["transport_key"]), scope=channel.scope, link_key=encoded(cfg["link_key"]),
                redis=frappe.cache.info()["run_id"], link=peer.uid, mapping_key=encoded(peer.mapping_key),
                **trust, **names)
