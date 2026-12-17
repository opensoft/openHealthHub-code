"""Clean operator entry. Its pipe carries allowed actions and bounded outcomes only."""
import json
from pathlib import Path
import sys

from procedures import follow
from telemetry import require


def issue(command):
    print(command, flush=True)
    line = sys.stdin.buffer.readline(2049)
    require(0 < len(line) < 2049 and line.endswith(b"\n"))
    return json.loads(line)


def main():
    kind = follow(Path("operator.md").read_bytes(), issue)
    print(kind, flush=True)
