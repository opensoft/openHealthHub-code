"""Compile offline. Export only the test executables reported by Cargo."""
import json
from pathlib import Path
from shutil import copy2
import subprocess

suite = Path("/suite")
suite.mkdir()
for root in (".", "route-authorization"):
    subprocess.run(["cargo", "fmt", "--check"], cwd=root, check=True)
    subprocess.run(["cargo", "clippy", "--locked", "--offline", "--all-targets", "--", "-D", "warnings"],
                   cwd=root, check=True)
    stream = subprocess.check_output(
        ["cargo", "test", "--locked", "--offline", "--no-run", "--message-format=json-render-diagnostics"],
        cwd=root,
    )
    for line in stream.splitlines():
        item = json.loads(line)
        if item.get("executable") and item["profile"]["test"]:
            target = suite / item["target"]["name"]
            if target.exists():
                raise SystemExit("duplicate test target")
            copy2(item["executable"], target)

for required in ("openhealthhub-profile", "openhealthhub_route_authorization", "isolation", "authorization"):
    if not (suite / required).is_file():
        raise SystemExit(f"missing test target {required}")
