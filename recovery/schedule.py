"""Bound the wait by the chart's existing first retry deadline."""
import time


def remaining(mid, rows, now):
    if len(rows) != 1 or tuple(rows[0][:4]) != (mid, 1, "ready", "retry"):
        raise ValueError("unproven source retry")
    due = rows[0][4]
    if type(due) is not int or due > now+60 or due < 0:
        raise ValueError("invalid source deadline")
    return max(0, due-now)


def await_ready(observe, *, sleep=time.sleep, clock=time.monotonic):
    deadline = clock()+60
    while (budget := deadline-clock()) > 0:
        delay = observe()
        if type(delay) is not int or not 0 <= delay <= 60:
            raise ValueError("invalid native delay")
        if delay == 0 and clock() < deadline:
            return
        sleep(min(budget, delay+0.2))
    raise TimeoutError("native retry unavailable")
