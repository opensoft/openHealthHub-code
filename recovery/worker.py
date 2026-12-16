"""One in-flight delivery per worker, assigned over a private pipe."""
import hmac
import json
import sys


def receive():
    message = sys.stdin.buffer.readline(65536)
    if not message.endswith(b"\n"):
        raise ValueError("worker stopped")
    return json.loads(message)


def main():
    key = bytes(receive())
    if len(key) != 32:
        raise ValueError("worker identity")
    delivery = None
    for operation in ("acquire", "dispatch"):
        raw = receive()
        command = json.loads(raw)["command"]
        if command["op"] != operation:
            raise ValueError("invalid work sequence")
        if operation == "acquire":
            delivery = command["delivery"]
        elif command["lease"]["delivery"] != delivery:
            raise ValueError("changed assignment")
        tag = hmac.digest(key, raw.encode(), "sha256").hex()
        print(json.dumps(tag), flush=True)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        raise SystemExit(1) from None
