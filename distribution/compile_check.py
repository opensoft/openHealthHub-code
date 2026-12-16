"""Private compiler acceptance. Invoke explicitly with both immutable images loaded."""
from hashlib import sha256
from pathlib import Path
import json
import os
import subprocess
import sys
import tomllib
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from test_release import require_module


def stripped(binary):
    with os.fdopen(os.memfd_create("check"), "wb") as stream:
        stream.write(binary)
        stream.flush()
        table = subprocess.check_output(
            ["/usr/bin/readelf", "-WS", f"/proc/self/fd/{stream.fileno()}"],
            pass_fds=(stream.fileno(),), timeout=10)
    return b".text " in table and not any(name in table for name in
                                         (b".debug_", b".zdebug_", b".symtab "))


class Compilation(unittest.TestCase):
    def test_fresh_optimized_builds(self):
        build = require_module(self, "build_release")
        head = subprocess.check_output(["git", "-C", HERE, "rev-parse", "HEAD"]).decode().strip()
        first = build.twice(head)
        self.verify_files(first)

    def verify_files(self, first):
        self.assertEqual(set(first), {"notices.json", "bin/recovery"})
        binary = first["bin/recovery"]
        self.assertEqual(binary[:6], b"\x7fELF\x02\x01")
        self.assertTrue(stripped(binary))
        self.assertEqual(binary.count(b"/tmp/work"), 0)
        inventory = json.loads(first["notices.json"])
        lock = tomllib.loads((HERE.parent/"durable-delivery/Cargo.lock").read_text())
        expected = {p["name"]+"-"+p["version"]: p["checksum"]
                    for p in lock["package"] if "source" in p}
        self.assertEqual(len(expected), 129)
        crates = inventory["crates"]
        self.assertEqual({k: v["digest"] for k, v in crates.items()}, expected)
        self.assertTrue(all(v["license"] and v["notices"] for v in crates.values()))
        self.assertTrue(inventory["rust"])
        print("Independent optimized builds match", sha256(binary).hexdigest(), len(crates))


if __name__ == "__main__":
    unittest.main()
