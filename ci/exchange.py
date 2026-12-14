"""Run only disposable 004 processes. Private peer objects never enter the build."""
import argparse
from hashlib import sha256
import io
from pathlib import Path
import sys
import tarfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import delivery

LOCK = "e53c186cb1f8990e02f30f73f8c9572ef849363ab08d3cf1ddfc8d9712d2a78d"
MAPPING = "b29b3169874e0e5a372c8af6e90874ef360c635d81a443667d8891a5ee01168b"


def pack(peers, contracts):
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w") as tar:
        def add(path, name):
            if not path.is_file() or path.is_symlink() or data.tell() + path.stat().st_size > 64*1024**2:
                raise SystemExit("unexpected peer input")
            tar.add(path, arcname=name, recursive=False)

        for rel, expected in [("upstreams.lock.json", LOCK), ("v1/openchart-mapping.json", MAPPING)]:
            path = contracts / rel
            if sha256(path.read_bytes()).hexdigest() != expected:
                raise SystemExit("contract drift")
            add(path, "contracts/" + rel)
        for project in ("openChart", "openPractice"):
            for leg in ("", "spec", "code"):
                sub = Path(project) / leg
                repo = peers / sub
                # Only Git object data and refs. No config, hooks, remote URLs or worktree.
                for path in [repo / "HEAD", repo / "shallow", repo / "packed-refs",
                             *sorted((repo / "refs").rglob("*")),
                             *sorted((repo / "objects").rglob("*"))]:
                    if path.is_file() and not (path.parent == repo / "objects/info"):
                        add(path, (Path("peers") / sub / path.relative_to(repo)).as_posix())
    return data.getvalue()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--peers", type=Path)
    parser.add_argument("--contracts", type=Path)
    args = parser.parse_args()
    if bool(args.peers) != bool(args.contracts):
        parser.error("supply both the pinned bare peer root and contract directory")
    delivery.preflight(delivery.build("gate"))
    image = delivery.build("exchange")
    archive = pack(args.peers, args.contracts) if args.peers else b""
    mode = "native" if archive else "protocol"
    script = """
        umask 077
        python3 -I /retention.py
        mkdir -m 700 /tmp/socket
        initdb -D /tmp/data --auth-local=peer --auth-host=reject --no-locale -E UTF8 >/dev/null
        pg_ctl -D /tmp/data -o "-k /tmp/socket -h '' -c log_min_messages=fatal -c log_min_error_statement=panic -c shared_buffers=16MB" -w start >/dev/null
        trap 'pg_ctl -D /tmp/data -m immediate -w stop >/dev/null' EXIT
        python3 -IB /tests/run_exchange.py """ + mode
    delivery.launch(image, ["timeout", "--signal=KILL", "300s", "sh", "-ec", script],
                    input=archive, timeout=345, check=True)


if __name__ == "__main__":
    main()
