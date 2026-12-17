"""Independent synthetic inputs for the operation checks."""
from importlib import import_module, util

KEY = bytes(range(32))


def module(test, name):
    test.assertIsNotNone(util.find_spec(name), "missing " + name)
    return import_module(name)


def reading(**changes):
    return {"alive": True, "authority": True, "storage": True, "route": "idle",
            "authorized": 0, "queued": 0, "held": 0, "uncertain": 0, "expired": 0,
            "rejected": 0, "disposal": "pending", "progress": 0} | changes
