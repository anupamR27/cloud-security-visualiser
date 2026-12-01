from collections import deque
from collections.abc import Callable
from ipaddress import IPv6Address, ip_address
from math import ceil
from threading import Lock
from time import monotonic

from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send


ENDPOINT_LIMITS = {
    "/api/scan": 30,
    "/api/validate": 10,
    "/api/scan-custom": 10,
    "/api/remediate": 5,
    "/api/report": 2,
}
WINDOW_SECONDS = 60
SERVICE_LIMIT = 120
UNKNOWN_LIMIT = 30
REPORT_INTERVAL = 30
MAX_CLIENTS = 1024


def client_identity(scope: Scope, trust_client_address: bool) -> str | None:
    # Trust is an operator decision; a valid peer IP need not identify an end user.
    client = scope.get("client")
    if not trust_client_address or not client:
        return None
    host = client[0]
    if not isinstance(host, str) or "%" in host:
        return None
    try:
        address = ip_address(host)
    except ValueError:
        return None
    if isinstance(address, IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return str(address)


class RateLimiter:
    def __init__(self, clock: Callable[[], float] = monotonic) -> None:
        self.clock = clock
        self.lock = Lock()
        self.service = deque()
        self.unknown = deque()
        self.unknown_endpoints = {}
        self.clients = {}

    def check(
        self, client: str | None, path: str, *, count_endpoint: bool = True
    ) -> int | None:
        """Record admission; return retry seconds when a gate rejects it."""
        path = path.rstrip("/")
        with self.lock:
            now = self.clock()
            cutoff = now - WINDOW_SECONDS
            for timestamps in (self.service, self.unknown):
                while timestamps and timestamps[0] <= cutoff:
                    timestamps.popleft()
            for identity, buckets in list(self.clients.items()):
                for endpoint, timestamps in list(buckets.items()):
                    while timestamps and timestamps[0] <= cutoff:
                        timestamps.popleft()
                    if not timestamps:
                        del buckets[endpoint]
                if not buckets:
                    del self.clients[identity]
            for endpoint, timestamps in list(self.unknown_endpoints.items()):
                while timestamps and timestamps[0] <= cutoff:
                    timestamps.popleft()
                if not timestamps:
                    del self.unknown_endpoints[endpoint]

            if len(self.service) >= SERVICE_LIMIT:
                return max(1, ceil(self.service[0] + WINDOW_SECONDS - now))
            self.service.append(now)

            if client is None:
                if len(self.unknown) >= UNKNOWN_LIMIT:
                    return max(1, ceil(self.unknown[0] + WINDOW_SECONDS - now))
                self.unknown.append(now)

            if not count_endpoint or path not in ENDPOINT_LIMITS:
                return None
            if client is None:
                buckets = self.unknown_endpoints
            else:
                if client not in self.clients:
                    if len(self.clients) >= MAX_CLIENTS:
                        expires = min(
                            max(times[-1] for times in entry.values())
                            for entry in self.clients.values()
                        ) + WINDOW_SECONDS
                        return max(1, ceil(expires - now))
                    self.clients[client] = {}
                buckets = self.clients[client]

            timestamps = buckets.setdefault(path, deque())
            available_at = now
            if len(timestamps) >= ENDPOINT_LIMITS[path]:
                available_at = timestamps[0] + WINDOW_SECONDS
            if path == "/api/report" and timestamps:
                available_at = max(available_at, timestamps[-1] + REPORT_INTERVAL)
            if available_at > now:
                return max(1, ceil(available_at - now))
            timestamps.append(now)
            return None


class RateLimitMiddleware:
    def __init__(self, app: ASGIApp, *, count_endpoint: bool = True) -> None:
        self.app = app
        self.count_endpoint = count_endpoint

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http" and not (
            scope["method"] == "GET" and scope["path"] == "/api/health"
        ):
            state = scope["app"].state
            identity = client_identity(scope, state.trust_client_address)
            retry = state.rate_limiter.check(
                identity, scope["path"], count_endpoint=self.count_endpoint
            )
            if retry is not None:
                response = JSONResponse(
                    {"detail": "Too many requests. Please retry later."},
                    status_code=429,
                    headers={"Retry-After": str(retry)},
                )
                await response(scope, receive, send)
                return
        await self.app(scope, receive, send)
