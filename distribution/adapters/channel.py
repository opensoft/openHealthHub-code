"""Frame a command using an external role signer and independent current votes."""
import json


def envelope(row, command, actor, sign):
    body = {k: row[k] for k in ("generation", "revision", "challenge")}
    message = json.dumps(body | {"command": command}, sort_keys=True,
                         separators=(",", ":"), allow_nan=False).encode()
    signature = sign(actor, message)
    current = [sign(role, b"current/"+message) for role in ("source", "destination", "pause")]
    return {"payload": message.decode(), "signature": signature, "current": current}
