"""The verified operator follows a closed guide with no controller input."""
from hashlib import sha256

from telemetry import FLAGS, number, require, validate

GUIDE = "11852e6191c52d469284d33b3d391ad9b1844b8bc256c7653139cb9bf10d0c7d"
BEGIN = ("configure", "install", "start", "draft", "source", "destination", "publish",
         "exchange", "review", "backup", "watch")
RECOVERY = {"receipt": ("pause", "inspect", "upgrade", "restore", "rollback", "compare", "resume"),
            "storage": ("hold",), "authority": ("pause", "hold"),
            "service": ("restart", "pause", "hold")}
END = "dispose"


def parse(data):
    require(sha256(data).hexdigest() == GUIDE)
    lines = [line for line in data.decode().splitlines() if line.startswith("| ")]
    rows = [tuple(part.strip() for part in line[1:-1].split("|")) for line in lines[1:]]
    require(all(len(row) == 7 and all(row) for row in rows))
    book = {row[2]: row for row in rows}
    require(len(book) == len(rows))
    require(set(book) == {END, *BEGIN, *(cmd for steps in RECOVERY.values() for cmd in steps)})
    return book


def diagnose(view):
    require(type(view) is dict and view.get("stale") is False and number(view.get("age")) == 0)
    sample = validate({k: v for k, v in view.items() if k not in ("stale", "age")})
    require(sample["disposal"] == "pending" and not sample["expired"])
    if not sample["alive"] or not sample["storage"]:
        require(sample["route"] == "unknown" and sample["authority"] and not sample["storage"])
        return "storage" if sample["alive"] else "service"
    require(sample["route"] in ("idle", "paused") and not sample["authorized"])
    require(not sample["queued"] and not sample["held"] and sample["uncertain"] <= 1)
    causes = [k for k in FLAGS[1:] if not sample[k]]
    if sample["uncertain"]:
        causes.append("receipt")
    require(len(causes) == 1)
    return causes[0]


def follow(data, issue):
    book = parse(data)
    def perform(step):
        return issue(book[step][2])
    for command in BEGIN[:-1]:
        require(perform(command) == "verified")
    cause = diagnose(perform(BEGIN[-1]))
    for command in (*RECOVERY[cause], END):
        require(perform(command) == "verified")
    return cause
