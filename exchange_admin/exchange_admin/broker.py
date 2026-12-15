"""Request-scoped bridge. The harness owns authentication and both destinations."""
from dataclasses import dataclass
from typing import Callable


@dataclass(frozen=True, slots=True, repr=False)
class ScopedChannel:
    user: str
    tenant_id: str
    route_id: str
    post: Callable

    def send(self, *, operation, revision=None, digest=None, delivery_id=None):
        if operation not in ("draft", "publish", "resume", "review", "audit", "retry", "pause"):
            return 404, None
        body = {"operation": operation, "tenant_id": self.tenant_id, "route_id": self.route_id}
        for key, value in (("revision", revision), ("digest", digest), ("delivery_id", delivery_id)):
            if value is not None:
                body[key] = value
        path = "/management/v1/retry" if operation == "retry" else "/management/v1/control"
        return self.post(path, body)
