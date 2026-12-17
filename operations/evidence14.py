"""Custodian check of a detached result against separately recorded digests."""
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import intake
import procedures
from intake import canonical, digest, require

SUCCESS = "verified"
RECEIPT = "receipt"


def confirm(payload, expected):
    require(digest(payload) == expected)
    value = json.loads(payload)
    require(canonical(value) == payload)
    return value


def exact_fields(item, names):
    require(type(item) is dict and item.keys() == set(names))


def check_identity(identity):
    exact_fields(identity, ("source", "guide", "launcher", "digest", "manifest", "signer"))
    for name, value in identity.items():
        size = 40 if name == "source" else 64
        require(type(value) is str and len(value) == size and re.fullmatch("[0-9a-f]+", value))
        require(value != "0"*size)


def check_case(case, run):
    require(type(case) is dict)
    cause = case.get("cause")
    require(type(cause) is str and cause in procedures.RECOVERY)
    count = 2 if cause == RECEIPT else 1
    routes = ["disabled", "idle", "active", "idle"]
    if cause == RECEIPT:
        routes.append("active")
    if cause != "storage":
        routes.append("paused")
    expected = {"run": run, "cause": cause, "diagnosis": cause,
                "steps": [*procedures.BEGIN, *procedures.RECOVERY[cause], procedures.END],
                "routes": routes, "reviewed": 1, "disposal": SUCCESS, "generation": count,
                "opened": ["service", "storage"] if cause == "service" else [cause],
                "age": 10, "missing": True,
                "native": {"accepted": count, "receipts": count,
                           "billing": 0, "batches": 0, "outbound": 0}}
    require(canonical(case) == canonical(expected))
    return cause


def verify(report, identity, witness):
    require(digest(canonical(report)) == witness)
    check_identity(identity)
    exact_fields(report, ("run", "identity", "disposal", "groups"))
    require(report["identity"] == identity and report["disposal"] == SUCCESS)
    run = report["run"]
    require(type(run) is str and re.fullmatch("[a-f0-9]{64}", run) and run != "0"*64)
    groups = report["groups"]
    require(type(groups) is list and len(groups) == 2)
    seen = set()
    for pair in groups:
        require(type(pair) is list and len(pair) == 2)
        for case in pair:
            cause = check_case(case, run)
            require(cause not in seen)
            seen.add(cause)
    require(seen == procedures.RECOVERY.keys())


def candidate(home, receipt):
    record = confirm(intake.private_bytes(home/"approval.json", 2048), receipt)
    exact_fields(record, ("proof", "approval", "guide", "launcher"))
    require(record["launcher"] == digest(intake.private_bytes(home/"intake.py", 65536)) ==
            digest(Path(intake.__file__).read_bytes()))
    meta, files = intake.opened(intake.private_bytes(home/"operations.tar", intake.LIMIT),
                                record["proof"], record["approval"])
    require(record["guide"] == procedures.GUIDE == meta["digests"][intake.GUIDE])
    require(record["launcher"] == meta["digests"][intake.OPS+"intake.py"])
    procedures.parse(files[intake.GUIDE])
    return dict(record["approval"], source=meta["source"], guide=record["guide"],
                launcher=record["launcher"], manifest=digest(canonical(meta)))


def main():
    try:
        require(len(sys.argv) == 4)
        home, receipt, witness = sys.argv[1:]
        identity = candidate(Path(home), receipt)
        line = sys.stdin.buffer.read(32769)
        require(0 < len(line) <= 32768 and line.endswith(b"\n"))
        verify(confirm(line[:-1], witness), identity, witness)
        print("Verified four installed operator cases and disposal. Site acceptance remains open.")
    except (OSError, ValueError, TypeError, LookupError, RuntimeError, intake.subprocess.SubprocessError):
        raise SystemExit("operations evidence held") from None


if __name__ == "__main__":
    main()
