"""One short-lived decision adapter per assigned participant."""
import json
import os
from pathlib import Path
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from client import channels, confine, read, send, keyboard, LIMIT


class Decision:
    def __init__(self, transport, context):
        self.transport = transport
        self.context = context
        self.side = context.split()[-1]
        self.snapshot = self.pending = None

    def action(self):
        if not self.snapshot or self.snapshot["state"] == "disabled":
            return None
        return "revoke" if self.snapshot[self.side] else "grant"

    def review(self):
        send(self.transport, b"review")
        response = read(self.transport, time.monotonic()+6)
        if not response.startswith(b"{"):
            return response.decode("ascii")
        policy = self.snapshot = json.loads(response)
        digest = policy["digest"] or "no draft"
        source = "yes" if policy["source"] else "no"
        dest = "yes" if policy["destination"] else "no"
        return (f"{self.context} | {policy['state']} revision={policy['revision']} {digest} "
                f"source={source} destination={dest} | {self.action() or 'review only'}")

    def choose(self, action, snapshot):
        prompt = "confirm " + os.urandom(6).hex()
        self.pending = (prompt, action, snapshot)
        impact = "Independent approval still required."
        if action == "revoke":
            impact = ("Pauses this active route immediately." if snapshot["state"] == "active"
                      else "Removes your permission without activating the route.")
        return f"{self.context} | {action} revision={snapshot['revision']}. {impact} cancel or {prompt}"

    def reply(self, line):
        previous, pending = self.snapshot, self.pending
        action = self.action()
        self.snapshot = self.pending = None
        if line == "cancel":
            return "Cancelled. Review again."
        if line == "review":
            return self.review()
        if action and action == line:
            return self.choose(action, previous)
        if pending and pending[0] == line:
            operation = pending[1]
            send(self.transport, operation.encode("ascii"))
            answer = read(self.transport, time.monotonic()+6).decode("ascii")
            if operation == "revoke" and answer != "confirmed revoke":
                answer += ". For an urgent pause contact the independent operator."
            return answer
        return "No change. Type review."


def serve():
    confine()
    end = time.monotonic()+LIMIT
    channel, transport = channels(2, end)
    tag = keyboard(end)
    context = keyboard(end, 96).decode("ascii")
    if context.split()[-1] not in ("source", "destination"):
        return
    if read(channel, end) != tag or read(transport, end) != tag:
        return
    send(channel, b"bound")
    session = Decision(transport, context)
    while True:
        packet = read(channel, end, 64)
        command = packet.decode("ascii") if packet.isascii() else ""
        send(channel, session.reply(command).encode("ascii"))


if __name__ == "__main__":
    try:
        serve()
    except (EOFError, OSError):
        sys.exit(0)
