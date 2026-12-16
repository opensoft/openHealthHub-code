"""Respect the chart's native due time independently of the hub backoff."""
import time


def window(attempt):
    if type(attempt) is not int or attempt not in (1, 2):
        raise ValueError("no retry available")
    return 30 * 2**attempt


def remaining(mid, rows, now, *, attempt=1):
    if len(rows) != 1 or tuple(rows[0][:4]) != (mid, attempt, "ready", "retry"):
        raise ValueError("unproven source retry")
    due = rows[0][4]
    if type(due) is not int or due > now+window(attempt) or due < 0:
        raise ValueError("invalid source deadline")
    return max(0, due-now)


def await_ready(observe, *, attempt=1, sleep=time.sleep, clock=time.monotonic):
    limit = window(attempt)
    deadline = clock()+limit
    while (budget := deadline-clock()) > 0:
        delay = observe(budget)
        if type(delay) is not int or not 0 <= delay <= limit:
            raise ValueError("invalid native delay")
        budget = deadline-clock()
        if budget <= 0:
            break
        if delay == 0:
            return
        sleep(min(budget, delay+0.2))
    raise TimeoutError("native retry unavailable")
