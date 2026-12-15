"""Load only pinned local implementations. Never emit test bodies on failure."""
from hashlib import sha256
import json
from pathlib import Path
import sys
import tarfile
from tempfile import TemporaryDirectory
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import qualify


class Summary(unittest.TestResult):
    def _exc_info_to_string(self, err, test):
        # Retain locations useful for diagnosis, never values, payloads or URLs.
        frames = []
        tb = err[2]
        while tb:
            file = Path(tb.tb_frame.f_code.co_filename)
            if file.parent == HERE:
                frames.append(file.name + "@" + str(tb.tb_lineno))
            tb = tb.tb_next
        return " ".join([test.id(), err[0].__name__, *frames])


def run(name):
    suite = unittest.defaultTestLoader.loadTestsFromName(name)
    report = Summary()
    suite.run(report)
    for _, details in report.failures + report.errors:
        print(details, flush=True)
    print(name, "ran", report.testsRun, "failed", len(report.errors)+len(report.failures), flush=True)
    return report.wasSuccessful() and report.testsRun > 0 and not report.skipped


def main():
    if sys.argv[1:] == ["native"]:
        with TemporaryDirectory(dir="/tmp") as tmp:
            root = Path(tmp)
            with tarfile.open(fileobj=sys.stdin.buffer, mode="r|") as tar:
                for member in tar:
                    qualify.require(member.isfile(), "unexpected peer input")
                    tar.extract(member, root, filter="data")
            for name in ("openPractice", "openChart"):
                for leg in ("", "spec", "code"):
                    (root / "peers" / name / leg / "refs").mkdir(exist_ok=True)
            lock = (root / "contracts/upstreams.lock.json").read_bytes()
            qualify.require(sha256(lock).hexdigest() ==
                            "e53c186cb1f8990e02f30f73f8c9572ef849363ab08d3cf1ddfc8d9712d2a78d",
                            "upstream lock drift")
            qualify.export(root / "peers", json.loads(lock), root)
            sys.path.extend(map(str, (root, root/"src", root/"deploy/practicelab")))
            import native
            native.configure(root / "contracts")
            ok = run("test_exchange")
            ok = run("test_native") and ok
    elif sys.argv[1:] == ["protocol"]:
        ok = run("test_exchange")
    else:
        raise SystemExit("unknown qualification mode")
    ok = run("test_administration") and ok
    if not ok:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
