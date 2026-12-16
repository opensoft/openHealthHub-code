"""Read just the immutable source packages from the six local bare repositories."""
from base64 import b64encode
from hashlib import sha256
import io
import json
from pathlib import Path
import re
import subprocess as sp
import tarfile

HERE = Path(__file__).resolve().parent
CONTRACTS = HERE.parents[1] / "spec/contracts"
IMAGE = "sha256:7139d3ca7649d265498baba9d8fa470541fc9ec955eecd4d8d389c150291b4e1"
LAYERS = "f5dbfd61b47dad0bb7f37d3b3da04eedc71ebe8c9038dc41fbca6f261c976d2a"
LOCK = "e53c186cb1f8990e02f30f73f8c9572ef849363ab08d3cf1ddfc8d9712d2a78d"
FACTS = "716d24015cb1a25455241f54681435ee1b79bad0bc028c3438e1710b4317da73"
LINK = "82d87592de7101a5aa0ac4a4c926a4c5ebced906f48508ca4961685905f600a3"
MAPPING = "b29b3169874e0e5a372c8af6e90874ef360c635d81a443667d8891a5ee01168b"
PACKAGES = {
    "chart": "d83fbd56c2872395c2e71eab135dd441d3fd34652f6e25458968e84153a9201f",
    "practice": "52697d4ad6b988fae22f3b7cdb49c485ef5c505b891d170137944ba8294030ad",
}


def require(condition):
    if not condition:
        raise ValueError("unverified installation")


def read(path, expected):
    require(path.resolve() == path and path.is_file())
    blob = path.read_bytes()
    require(sha256(blob).hexdigest() == expected)
    return json.loads(blob)


def git(repo, *args):
    return sp.check_output(["git", "--no-replace-objects", "--no-optional-locks", "-C",
                            repo, *args], timeout=30, stderr=sp.DEVNULL)


def verify_package(role, files):
    digest = sha256()
    for name, data in sorted(files.items()):
        require(re.fullmatch("[a-zA-Z0-9._/-]+", name) and ".." not in name and
                name.startswith(("open_" + role + "/", "claimlab/")))
        digest.update(name.encode() + b"\x00" + sha256(data).digest())
    require(digest.hexdigest() == PACKAGES.get(role))


def package(base, role):
    require(role in PACKAGES)
    project = "open" + role.title()
    root = base / project
    lock = read(CONTRACTS / "upstreams.lock.json", LOCK)
    mapping = read(CONTRACTS / "v1/openchart-mapping.json", MAPPING)
    require((mapping["facts_pin"], mapping["link_pin"]) == (FACTS, LINK))
    for leg, commit in lock[project].items():
        repo = root if leg == "root" else root / leg
        require(repo.resolve() == repo and (repo / "HEAD").is_file())
        require(not (repo / "objects/info/alternates").exists())
        require(git(repo, "rev-parse", "--is-bare-repository") == b"true\n")
        require(git(repo, "rev-parse", "HEAD").decode().strip() == commit)
        if leg != "root":
            require(git(root, "rev-parse", "HEAD:"+leg).decode().strip() == commit)
    paths = ["open_chart/"] if role == "chart" else ["src/open_practice/", "src/claimlab/"]
    raw = git(root / "code", "archive", "--format=tar", lock[project]["code"], "--", *paths)
    require(len(raw) <= 4194304)
    files = {}
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
        for entry in archive:
            if entry.isdir():
                continue
            name = entry.name.removeprefix("src/")
            require(entry.isfile() and name not in files)
            files[name] = archive.extractfile(entry).read()
    verify_package(role, files)
    for name, digest in lock["contracts"].items():
        path = "openspec/changes/define-mvp-practice-foundation/contracts/" + name
        expected = git(base / "openPractice/spec", "show", lock["openPractice"]["spec"]+":"+path)
        require(sha256(expected).hexdigest() == digest)
        require(files["open_"+role+"/ehr_contracts/"+name] == expected)
    return {k: b64encode(v).decode() for k, v in files.items()}


def check_sites(rows):
    require(len(rows) == 6)
    for field in ("site", "ledger", "redis", "network", "pid", "ipc", "mount", "token"):
        values = [row[field] for row in rows]
        require(all(values) and len(set(values)) == 6)
    trust = ("key", "link_key", "mapping_key", "chart_signer", "practice_signer")
    for field in ("pair", "link", "tenant", "scope", *trust):
        values = [row.get(field) for row in rows]
        require(all(values) and len(set(values)) == 3 and values[::2] == values[1::2])
    require(len({row[k] for row in rows[::2] for k in trust}) == 3 * len(trust))
    for row, role in zip(rows, ("chart", "practice")*3, strict=True):
        require(row["role"] == role and row["app"] == "open_"+role and row["version"] == "0.1.0")
        require(row["tables"] == 23 and row["retired"] is True and row["digest"] == PACKAGES[role])
        require((row["facts"], row["link_pin"], row["mapping"]) == (FACTS, LINK, MAPPING))
        require(row["site"].endswith(".localhost"))
