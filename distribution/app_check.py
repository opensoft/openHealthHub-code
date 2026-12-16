"""Offline wheel installation inside the separately pinned Frappe prerequisite."""
from base64 import b64decode
from hashlib import sha256
import importlib.metadata as metadata
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def install_members(destination, files):
    for key, data in files.items():
        path = destination/key
        if not path.resolve().is_relative_to(destination):
            raise ValueError("invalid member")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b64decode(data, validate=True))


def wheel():
    os.umask(0o077)
    packet = json.load(sys.stdin)
    inputs = packet["inputs"]
    for name in ("frappe", "pip", "wheel", "setuptools"):
        if metadata.version(name) != inputs[name]:
            raise ValueError("unexpected dependency")
    if sha256(Path("apps/frappe/LICENSE").read_bytes()).hexdigest() != inputs["frappe_license"]:
        raise ValueError("license")
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        app = root/"exchange_admin"
        destination = root/"client"
        install_members(root, packet["files"])
        subprocess.run([sys.executable, "-IB", "-m", "pip", "install", "--isolated",
                        "--disable-pip-version-check", "--no-index", "--no-cache-dir",
                        "--no-deps", "--no-build-isolation", "--no-compile",
                        "--target", destination, app],
                       stdin=subprocess.DEVNULL, capture_output=True, check=True, timeout=40)
        installed = {str(p.relative_to(destination)): sha256(p.read_bytes()).hexdigest()
                     for p in (destination/"exchange_admin").rglob("*") if p.is_file()}
        print(json.dumps(installed, sort_keys=True))


if __name__ == "__main__":
    wheel()
