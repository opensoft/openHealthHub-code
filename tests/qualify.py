"""Build a fresh isolated comparison from the pinned Git objects. No fetch, site or checkout edits."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
LEGS = ("code", "spec")
PEERS = ("openChart", "openPractice")
NATIVE = "openspec/changes/define-mvp-practice-foundation/contracts"


def git(repo, *args):
    return subprocess.check_output(["git", "--no-replace-objects", "-C", str(repo), *args])


def require(ok, message):
    if not ok:
        raise SystemExit(message)


def export(root, lock, work):
    for name in PEERS:
        peer = root / name
        pins = lock[name]
        require(git(peer, "rev-parse", "HEAD").decode().strip() == pins["root"], f"{name} assembly drift")
        for leg in LEGS:
            tree = git(peer, "ls-tree", pins["root"], leg).decode().strip()
            require(tree == f"160000 commit {pins[leg]}\t{leg}", f"{name} {leg} gitlink drift")
            head = git(peer / leg, "rev-parse", "HEAD").decode().strip()
            require(head == pins[leg], f"{name} {leg} checkout drift")
        paths = ["open_chart"] if name == "openChart" else [
            "src/open_practice", "deploy/practicelab/clinical_facts_qa.py"]
        archive = work / f"{name}.tar"
        git(peer / "code", "archive", "--format=tar", "--output=" + str(archive), pins["code"], *paths)
        with tarfile.open(archive) as stream:
            require(all(m.isfile() or m.isdir() for m in stream), "unexpected archive link")
            stream.extractall(work, filter="data")
    require(len(lock["contracts"]) == 2, "expected two distinct native channels")
    for name, digest in lock["contracts"].items():
        native = git(root / "openPractice" / "spec", "show", lock["openPractice"]["spec"] + ":" + NATIVE + "/" + name)
        require(sha256(native).hexdigest() == digest, f"canonical schema drift in {name}")
        for folder in (work / "open_chart", work / "src/open_practice"):
            require((folder / "ehr_contracts" / name).read_bytes() == native, f"schema drift in {folder.name}/{name}")
    print("Verified both assemblies, four component pins and both native schemas.", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--peers", required=True, type=Path)
    parser.add_argument("--contracts", type=Path, default=os.getenv("CONTRACTS_DIR"))
    parser.add_argument("--profile", type=Path, required=True)
    args = parser.parse_args()
    if not args.contracts:
        parser.error("set CONTRACTS_DIR or pass --contracts")
    contracts = args.contracts.resolve()
    lock = json.loads((contracts / "upstreams.lock.json").read_text())
    with TemporaryDirectory(prefix="ohh-") as directory:
        work = Path(directory)
        export(args.peers.resolve(), lock, work)
        # Use a fresh interpreter so a developer's site package cannot replace either peer.
        env = os.environ.copy()
        env.pop("PYTHONOPTIMIZE", None)
        env["PYTHONPATH"] = os.pathsep.join([str(work), str(work / "src"), str(work / "deploy/practicelab"),
                                            env.get("PYTHONPATH", "")])
        env["HUB_CONTRACTS"] = str(contracts)
        env["HUB_PROFILE"] = str(args.profile.resolve())
        for script in (work / "deploy/practicelab/clinical_facts_qa.py", HERE / "test_comparison.py"):
            subprocess.run([sys.executable, "-B", str(script)], env=env, cwd=work, check=True, timeout=240)


if __name__ == "__main__":
    main()
