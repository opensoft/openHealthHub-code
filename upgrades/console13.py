"""Operator-side private transport. The authorization and signing channels are external."""
from base64 import b64encode
from pathlib import Path
import subprocess

import release_pair
import seal
from seal import require

HERE = Path(__file__).resolve().parent
TRUSTED = """
import base64, os, sys, zipfile
with os.fdopen(os.memfd_create("approved"), "w+b") as f:
    with zipfile.ZipFile(f, "w") as z:
        for name, content in bootstrap.items():
            z.writestr(name,base64.b64decode(content,validate=True))
    f.flush()
    sys.path.insert(0, f"/proc/self/fd/{f.fileno()}")
    import trusted
    trusted.main()
"""


def entry():
    sources = {"seal.py": Path(seal.__file__), "release_pair.py": HERE/"release_pair.py",
               "trusted.py": HERE/"trusted.py"}
    encoded = {key: b64encode(path.read_bytes()).decode("ascii") for key, path in sources.items()}
    return "bootstrap="+repr(encoded)+"\n"+TRUSTED


def packet(action, original, upgrade, configuration, keys, plan, reports, decision):
    chunks = [original[0], upgrade[0], seal.encode(configuration), seal.encode(keys)]
    header = {"action": action, "base": original[1], "change": upgrade[1],
              "sizes": list(map(len, chunks)), "plan": plan, "reports": reports, "decision": decision}
    return seal.encode(header)+b"\n"+b"".join(chunks)


class Console:
    def __init__(self, target, upgrade, plan):
        self.target = target
        self.prior = (target.data, target.trust)
        self.meta, self.files = release_pair.verify(*upgrade)
        _, previous = release_pair.original(*self.prior)
        require(previous["seal.py"] == Path(seal.__file__).read_bytes(), "bootstrap")
        self.upgrade = upgrade
        self.plan = plan
        self.argv = ["docker", "exec", "-i", target.id, "python3", "-IBu", "-c", entry()]

    def data(self, action, reports, decision=None):
        return packet(action, self.prior, self.upgrade, self.target.plan, self.target.keys,
                      self.plan, reports, decision or {})

    def command(self, action, reports, decision=None, refuse=False):
        import json
        result = subprocess.run(self.argv, input=self.data(action, reports, decision),
                                capture_output=True, timeout=35, check=False)
        require(not result.stderr and result.returncode == int(refuse), "operator")
        require(result.stdout.count(b"\n") == 1, "protocol")
        row = json.loads(result.stdout)
        if refuse:
            import trusted
            require(row.keys() == {"error"} and row["error"] in trusted.CATEGORIES | {"hold"}, "response")
        else:
            require("error" not in row, "response")
        return row

    def open(self, action, reports, decision=None):
        proc = subprocess.Popen(self.argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL)
        try:
            proc.stdin.write(self.data(action, reports, decision))
            proc.stdin.flush()
            return proc
        except (OSError, ValueError):
            proc.stdin.close()
            proc.stdout.close()
            proc.wait(timeout=30)
            raise
