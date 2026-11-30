import json
import unittest
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from unittest.mock import AsyncMock, patch

from main import app
from rate_limiting import ENDPOINT_LIMITS, MAX_CLIENTS, RateLimiter, client_identity
from scenarios import load_scenario


class RateLimitTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self.now = 0.0
        self.limiter = RateLimiter(clock=lambda: self.now)
        for name, value in (("rate_limiter", self.limiter), ("trust_client_address", True)):
            replacement = patch.object(app.state, name, value)
            replacement.start()
            self.addCleanup(replacement.stop)

    async def request(self, path="/api/validate", client="192.0.2.1", method="POST",
                      headers=(), body=None):
        if body is None:
            body = json.dumps(load_scenario("secure").model_dump()).encode()
        scope = {
            "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1",
            "method": method, "scheme": "http", "path": path,
            "raw_path": path.encode(), "query_string": b"", "root_path": "",
            "headers": [(b"content-type", b"application/json"), *headers],
            "client": (client, 12345) if client is not None else None,
            "server": ("testserver", 80),
        }
        receive = AsyncMock(return_value={"type": "http.request", "body": body})
        send = AsyncMock()
        await app(scope, receive, send)
        messages = [call.args[0] for call in send.await_args_list]
        return messages, receive

    def assert_limited(self, messages, retry) -> None:
        self.assertEqual([m["type"] for m in messages],
                         ["http.response.start", "http.response.body"])
        self.assertEqual(messages[0]["status"], 429)
        headers = dict(messages[0]["headers"])
        self.assertEqual(headers[b"retry-after"], str(retry).encode())
        self.assertGreater(int(headers[b"retry-after"]), 0)
        self.assertEqual(headers[b"content-type"], b"application/json")
        self.assertEqual(json.loads(messages[1]["body"]),
                         {"detail": "Too many requests. Please retry later."})

    def test_exact_endpoint_limits(self) -> None:
        self.assertEqual(ENDPOINT_LIMITS, {
            "/api/scan": 30, "/api/validate": 10, "/api/scan-custom": 10,
            "/api/remediate": 5, "/api/report": 2,
        })
        for path, limit in ENDPOINT_LIMITS.items():
            if path == "/api/report":
                continue  # Spacing is verified separately below.
            with self.subTest(path=path):
                limiter = RateLimiter(clock=lambda: self.now)
                for _ in range(limit):
                    self.assertIsNone(limiter.check("192.0.2.1", path))
                self.assertEqual(limiter.check("192.0.2.1", path), 60)

    def test_report_spacing_and_no_accumulated_burst(self) -> None:
        for when, expected in ((0, None), (0, 30), (15, 15), (30, None),
                               (59, 1), (60, None), (300, None), (300, 30)):
            self.now = when
            self.assertEqual(self.limiter.check("192.0.2.1", "/api/report"), expected)

    def test_rolling_boundary_and_retry_rounding(self) -> None:
        for _ in range(10):
            self.assertIsNone(self.limiter.check("a", "/api/validate"))
        self.now = 59.2
        self.assertEqual(self.limiter.check("a", "/api/validate"), 1)
        self.now = 60
        self.assertIsNone(self.limiter.check("a", "/api/validate"))
        self.assertEqual(list(self.limiter.clients["a"]["/api/validate"]), [60])

    def test_independent_clients_endpoints_and_trailing_slash(self) -> None:
        for _ in range(10):
            self.limiter.check("a", "/api/validate")
        self.assertEqual(self.limiter.check("a", "/api/validate/"), 60)
        self.assertIsNone(self.limiter.check("b", "/api/validate"))
        self.assertIsNone(self.limiter.check("a", "/api/scan-custom"))

    def test_service_limit_across_clients(self) -> None:
        for index in range(120):
            self.assertIsNone(self.limiter.check(str(index), "/other"))
        self.assertEqual(self.limiter.check("new", "/other"), 60)
        self.assertEqual(len(self.limiter.service), 120)
        self.assertEqual(self.limiter.clients, {})
        self.now = 60
        self.assertIsNone(self.limiter.check("new", "/other"))

    def test_unknown_aggregate_is_separate_from_service(self) -> None:
        for _ in range(30):
            self.assertIsNone(self.limiter.check(None, "/other"))
        self.assertEqual(self.limiter.check(None, "/other"), 60)
        self.assertIsNone(self.limiter.check("known", "/other"))
        self.assertEqual(len(self.limiter.unknown), 30)
        self.assertEqual(len(self.limiter.service), 32)

    def test_unknown_endpoint_rejections_still_count_globally(self) -> None:
        for _ in range(10):
            self.assertIsNone(self.limiter.check(None, "/api/validate"))
        self.assertEqual(self.limiter.check(None, "/api/validate"), 60)
        self.assertEqual(len(self.limiter.service), 11)
        self.assertEqual(len(self.limiter.unknown), 11)
        self.assertEqual(len(self.limiter.unknown_endpoints["/api/validate"]), 10)

    def test_expired_client_records_are_removed(self) -> None:
        self.limiter.check("a", "/api/validate")
        self.limiter.check(None, "/api/report")
        self.now = 60
        self.limiter.check("b", "/other")
        self.assertEqual(self.limiter.clients, {})
        self.assertEqual(self.limiter.unknown_endpoints, {})
        self.assertFalse(self.limiter.unknown)

    def test_capacity_exhaustion_preserves_global_and_existing_clients(self) -> None:
        self.assertEqual(MAX_CLIENTS, 1024)
        # Seed the full bound: global admission normally limits growth even further.
        self.limiter.clients = {
            str(index): {"/api/scan": deque([0.0])} for index in range(MAX_CLIENTS)
        }
        self.assertEqual(self.limiter.check("new", "/api/scan"), 60)
        self.assertIsNone(self.limiter.check("0", "/api/scan"))
        self.assertIsNone(self.limiter.check(None, "/api/scan"))
        for _ in range(117):
            self.assertEqual(self.limiter.check("new", "/api/scan"), 60)
        self.assertEqual(len(self.limiter.clients), 1024)
        self.assertEqual(len(self.limiter.service), 120)
        self.assertEqual(self.limiter.check("0", "/api/scan"), 60)
        self.now = 60
        self.assertIsNone(self.limiter.check("new", "/api/scan"))
        self.assertEqual(set(self.limiter.clients), {"new"})

    def test_concurrent_checks_cannot_overspend(self) -> None:
        barrier = Barrier(20)
        def check(_):
            barrier.wait(timeout=5)
            return self.limiter.check("a", "/api/validate")
        with ThreadPoolExecutor(max_workers=20) as pool:
            results = list(pool.map(check, range(20)))
        self.assertEqual(results.count(None), 10)
        self.assertEqual(results.count(60), 10)

    def test_ip_validation_normalization_and_explicit_unknown_mode(self) -> None:
        for host, expected in (
            ("192.0.2.1", "192.0.2.1"), ("::ffff:192.0.2.1", "192.0.2.1"),
            ("2001:0db8:0:0:0:0:0:1", "2001:db8::1"), ("bad", None),
            ("fe80::1%eth0", None), ("", None), (123, None),
        ):
            with self.subTest(host=host):
                scope = {"client": (host, 12345)}
                self.assertEqual(client_identity(scope, True), expected)
                self.assertIsNone(client_identity(scope, False))
        self.assertIsNone(client_identity({}, True))

    async def test_api_success_until_limit_then_json_rejection_without_receive(self):
        for _ in range(10):
            messages, _ = await self.request()
            self.assertEqual(messages[0]["status"], 200)
        messages, receive = await self.request()
        self.assert_limited(messages, 60)
        receive.assert_not_awaited()

    async def test_spoofed_headers_cannot_change_identity(self):
        for index in range(11):
            messages, _ = await self.request(headers=[
                (b"x-forwarded-for", f"198.51.100.{index}".encode()),
                (b"forwarded", f"for=198.51.100.{index}".encode()),
            ])
        self.assert_limited(messages, 60)
        self.assertEqual(set(self.limiter.clients), {"192.0.2.1"})

    async def test_missing_invalid_and_untrusted_clients_share_unknown(self):
        for index in range(10):
            messages, _ = await self.request(client=None if index % 2 else "invalid")
            self.assertEqual(messages[0]["status"], 200)
        with patch.object(app.state, "trust_client_address", False):
            messages, _ = await self.request(client="198.51.100.5")
        self.assert_limited(messages, 60)
        self.assertEqual(self.limiter.clients, {})

    async def test_invalid_and_oversized_requests_count_and_429_precedes_413(self):
        messages, _ = await self.request(body=b"{}")
        self.assertEqual(messages[0]["status"], 422)
        for _ in range(9):
            messages, _ = await self.request(body=b"x" * 524289)
            self.assertEqual(messages[0]["status"], 413)
        messages, receive = await self.request(body=b"x" * 524289)
        self.assert_limited(messages, 60)
        receive.assert_not_awaited()

    async def test_health_exemption_keeps_size_limit_and_other_methods_count(self):
        for _ in range(120):
            self.limiter.check("a", "/other")
        messages, _ = await self.request("/api/health", method="GET", body=b"")
        self.assertEqual(messages[0]["status"], 200)
        messages, _ = await self.request("/api/health", method="GET", body=b"x" * 524289)
        self.assertEqual(messages[0]["status"], 413)
        messages, receive = await self.request("/api/health", method="POST")
        self.assert_limited(messages, 60)
        receive.assert_not_awaited()

    async def test_non_http_scopes_pass_through(self):
        from rate_limiting import RateLimitMiddleware
        for kind in ("lifespan", "websocket"):
            downstream, receive, send = AsyncMock(), AsyncMock(), AsyncMock()
            scope = {"type": kind}
            await RateLimitMiddleware(downstream)(scope, receive, send)
            downstream.assert_awaited_once_with(scope, receive, send)
            receive.assert_not_awaited()


if __name__ == "__main__":
    unittest.main()
