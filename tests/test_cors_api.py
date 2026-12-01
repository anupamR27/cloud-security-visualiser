import json
import os
import subprocess
import sys
import threading
import unittest
from contextlib import contextmanager
from unittest.mock import AsyncMock, patch

from starlette.middleware import Middleware

import main
from main import ProtectedCORSMiddleware, RequestSizeLimitMiddleware, app, parse_cors_origins
from rate_limiting import RateLimiter, RateLimitMiddleware
from api_safety import RequestSafetyMiddleware
from scenarios import load_scenario


ORIGIN = "https://frontend.example.test"
PREVIEW = "https://preview.example.test:8443"


@contextmanager
def cors_test_application(origins):
    """Inject test origins without relaxing the production environment parser."""
    middleware = [
        Middleware(item.cls, *item.args, **{**item.kwargs, "allow_origins": origins})
        if item.cls is ProtectedCORSMiddleware else item
        for item in app.user_middleware
    ]
    with patch.object(app, "user_middleware", middleware), patch.object(app, "middleware_stack", None):
        yield app


class CorsApiTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.now = 0.0
        self.limiter = RateLimiter(clock=lambda: self.now)
        self.enterContext(cors_test_application([ORIGIN, PREVIEW]))
        self.enterContext(patch.object(app.state, "rate_limiter", self.limiter))
        self.enterContext(patch.object(app.state, "trust_client_address", True))
        self.enterContext(patch.object(main, "pdf_guard", threading.Lock()))

    async def request(self, method="POST", path="/api/validate", headers=(),
                      body=None, chunks=None, client="192.0.2.1"):
        if body is None:
            body = json.dumps(load_scenario("secure").model_dump()).encode()
        scope = {
            "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1",
            "method": method, "scheme": "http", "path": path, "raw_path": path.encode(),
            "query_string": b"", "root_path": "",
            "headers": [(b"content-type", b"application/json"), *headers],
            "client": (client, 12345) if client is not None else None,
            "server": ("testserver", 80),
        }
        receive = AsyncMock(side_effect=chunks if chunks is not None else [
            {"type": "http.request", "body": body, "more_body": False}
        ])
        send = AsyncMock()
        await app(scope, receive, send)
        messages = [call.args[0] for call in send.await_args_list]
        self.assertEqual(sum(m["type"] == "http.response.start" for m in messages), 1)
        names = [name for name, _ in messages[0]["headers"]]
        self.assertEqual(len(names), len(set(names)))
        vary = dict(messages[0]["headers"]).get(b"vary", b"").lower().split(b",")
        self.assertLessEqual([v.strip() for v in vary].count(b"origin"), 1)
        return messages, receive

    async def preflight(self, origin=ORIGIN, requested="POST", requested_headers="content-type",
                        headers=(), **kwargs):
        return await self.request(method="OPTIONS", headers=[
            (b"origin", origin.encode()),
            (b"access-control-request-method", requested.encode()),
            (b"access-control-request-headers", requested_headers.encode()), *headers,
        ], **kwargs)

    def assert_origin(self, messages, origin=ORIGIN):
        headers = dict(messages[0]["headers"])
        self.assertEqual(headers[b"access-control-allow-origin"], origin.encode())
        self.assertNotIn(b"access-control-allow-credentials", headers)
        self.assertIn(b"origin", headers[b"vary"].lower())

    def test_origin_configuration(self):
        for raw in ("", "   "):
            self.assertEqual(parse_cors_origins(raw), [])
        self.assertEqual(parse_cors_origins(f" {ORIGIN}, {PREVIEW}, {ORIGIN} "), [ORIGIN, PREVIEW])
        self.assertEqual(parse_cors_origins("https://EXAMPLE.test:443,https://[::1]:8443"),
                         ["https://example.test", "https://[::1]:8443"])

    def test_unsafe_origin_configuration_is_rejected(self):
        for raw in ("*", "null", "http://localhost:5173", "https://*.example.test",
                    "https://user:password@example.test", "https://example.test/",
                    "https://example.test/api", "https://example.test?", "https://example.test#",
                    "https://bad host", "https://example.test:\n443", "https://example.test:",
                    "https://example.test:0", "https://example.test:65536", "https://-bad.test",
                    "https://bad_.test", "https://example.test,", "https://127.1",
                    "https://999.1.1.1", "https://[fe80::1%eth0]", "https://é.test",
                    "\x01https://frontend.example.test", "https://frontend.example.test\x7f"):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                parse_cors_origins(raw)

    def test_invalid_environment_rejects_application_startup(self):
        result = subprocess.run([sys.executable, "-B", "-c", "import main"],
                                env={**os.environ, "CORS_ALLOWED_ORIGINS": "*"},
                                capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("CORS_ALLOWED_ORIGINS must contain", result.stderr)

    def test_registered_middleware_order_and_policy(self):
        self.assertEqual([item.cls for item in app.user_middleware],
                         [RequestSafetyMiddleware, ProtectedCORSMiddleware, RateLimitMiddleware, RequestSizeLimitMiddleware])
        options = app.user_middleware[1].kwargs
        self.assertEqual(options["allow_methods"], ["GET", "POST"])
        self.assertEqual(options["allow_headers"], ["Content-Type"])
        self.assertFalse(options["allow_credentials"])
        self.assertEqual(options["expose_headers"], ["Retry-After", "X-Request-ID"])
        self.assertEqual(options["max_age"], 600)
        self.assertNotIn("allow_origin_regex", options)

    async def test_exact_origins_and_ports_on_actual_responses(self):
        for origin in (ORIGIN, PREVIEW, "https://frontend.example.test.evil.test",
                       "https://unapproved.example.test", "https://preview.example.test",
                       "http://frontend.example.test", "null"):
            messages, _ = await self.request("GET", "/api/health", headers=[(b"origin", origin.encode())])
            self.assertEqual(messages[0]["status"], 200)
            if origin in (ORIGIN, PREVIEW):
                self.assert_origin(messages, origin)
            else:
                self.assertNotIn(b"access-control-allow-origin", dict(messages[0]["headers"]))

    async def test_empty_configuration_grants_no_cross_origin_access(self):
        with cors_test_application([]):
            messages, _ = await self.request("GET", "/api/health", headers=[(b"origin", ORIGIN.encode())])
            self.assertNotIn(b"access-control-allow-origin", dict(messages[0]["headers"]))
            messages, _ = await self.preflight()
            self.assertEqual(messages[0]["status"], 400)
            self.assertNotIn(b"access-control-allow-origin", dict(messages[0]["headers"]))

    async def test_get_and_post_preflights(self):
        for method in ("GET", "POST"):
            messages, _ = await self.preflight(requested=method, requested_headers="Content-Type")
            self.assertEqual(messages[0]["status"], 200)
            self.assert_origin(messages)
            headers = dict(messages[0]["headers"])
            self.assertEqual(headers[b"access-control-allow-methods"], b"GET, POST")
            self.assertEqual(headers[b"access-control-max-age"], b"600")
            self.assertNotIn(b"*", b" ".join(headers.values()))

    async def test_disallowed_preflight_policy(self):
        for options in ({"origin": "https://evil.test"}, {"origin": "null"}, {"origin": ""},
                        {"requested": "DELETE"}, {"requested": ""},
                        {"requested_headers": "authorization"}, {"requested_headers": "cookie"},
                        {"requested_headers": "content-type,x-extra"},
                        {"headers": [(b"access-control-request-private-network", b"true")]}):
            with self.subTest(options=options):
                messages, _ = await self.preflight(**options)
                self.assertEqual(messages[0]["status"], 400)
        self.assertFalse(self.limiter.clients)

    async def test_all_preflights_account_once_without_endpoint_records(self):
        for index, (origin, client) in enumerate(((ORIGIN, None), ("null", None),
                                                 (ORIGIN, "192.0.2.1"), ("null", "192.0.2.1")), 1):
            messages, _ = await self.preflight(origin=origin, client=client, path="/api/report")
            self.assertEqual(messages[0]["status"], 200 if origin == ORIGIN else 400)
            self.assertEqual(len(self.limiter.service), index)
            self.assertEqual(len(self.limiter.unknown), min(index, 2))
            self.assertEqual(self.limiter.clients, {})
            self.assertEqual(self.limiter.unknown_endpoints, {})

    async def test_preflights_do_not_consult_exhausted_endpoint_quota(self):
        for _ in range(10):
            self.limiter.check("192.0.2.1", "/api/validate")
        for origin in (ORIGIN, "null"):
            messages, _ = await self.preflight(origin=origin)
            self.assertEqual(messages[0]["status"], 200 if origin == ORIGIN else 400)
        self.assertEqual(len(self.limiter.clients["192.0.2.1"]["/api/validate"]), 10)

    async def test_report_post_succeeds_immediately_after_all_preflights(self):
        for origin in (ORIGIN, "null"):
            self.now += 60
            await self.preflight(origin=origin, path="/api/report", client=None)
            messages, _ = await self.request(path="/api/report", client=None,
                                             headers=[(b"origin", ORIGIN.encode())])
            self.assertEqual(messages[0]["status"], 200)
            self.assertTrue(messages[1]["body"].startswith(b"%PDF"))
            self.assertEqual(list(self.limiter.unknown_endpoints["/api/report"]), [self.now])

    async def test_preflights_do_not_extend_existing_report_spacing(self):
        self.limiter.check("192.0.2.1", "/api/report")
        self.now = 29
        for origin in (ORIGIN, "null"):
            await self.preflight(origin=origin, path="/api/report")
        self.assertEqual(self.limiter.check("192.0.2.1", "/api/report"), 1)
        self.now = 30
        messages, _ = await self.request(path="/api/report")
        self.assertEqual(messages[0]["status"], 200)

    async def test_non_preflight_options_retain_endpoint_accounting(self):
        for headers in ([], [(b"origin", ORIGIN.encode())], [(b"access-control-request-method", b"POST")]):
            self.now += 60
            messages, _ = await self.request("OPTIONS", "/api/report", headers=headers)
            self.assertEqual(messages[0]["status"], 405)
            self.assertEqual(self.limiter.check("192.0.2.1", "/api/report"), 30)

    async def test_service_cap_covers_allowed_and_rejected_preflights(self):
        for index in range(120):
            messages, _ = await self.preflight(origin=ORIGIN if index % 2 else "null",
                                               client=f"192.0.2.{index + 1}")
            self.assertIn(messages[0]["status"], (200, 400))
        messages, receive = await self.preflight(headers=[(b"content-length", b"524289")])
        self.assertEqual(messages[0]["status"], 429)
        self.assert_origin(messages)
        self.assertEqual(dict(messages[0]["headers"])[b"retry-after"], b"60")
        self.assertEqual(json.loads(messages[1]["body"]), {"detail": "Too many requests. Please retry later."})
        receive.assert_not_awaited()
        self.assertEqual(len(self.limiter.service), 120)
        self.assertFalse(self.limiter.clients)

    async def test_unknown_cap_covers_allowed_and_rejected_preflights(self):
        for index in range(30):
            await self.preflight(origin=ORIGIN if index % 2 else "null", client=None)
        messages, receive = await self.preflight(client=None, body=b"x" * 524289)
        self.assertEqual(messages[0]["status"], 429)
        receive.assert_not_awaited()
        self.assertEqual(len(self.limiter.service), 31)
        self.assertEqual(len(self.limiter.unknown), 30)
        self.assertFalse(self.limiter.unknown_endpoints)

    async def test_oversized_preflights_declared_missing_and_understated_lengths(self):
        for origin in (ORIGIN, "null"):
            for length in (None, b"524289", b"1", b"invalid"):
                messages, receive = await self.preflight(origin=origin, body=b"x" * 524289,
                    headers=[] if length is None else [(b"content-length", length)])
                self.assertEqual(messages[0]["status"], 413)
                self.assertEqual(json.loads(messages[1]["body"]), {
                    "detail": "Request body exceeds the maximum size of 524288 bytes."
                })
                self.assertEqual(receive.await_count, 0 if length == b"524289" else 1)
                if origin == ORIGIN:
                    self.assert_origin(messages)
                else:
                    self.assertNotIn(b"access-control-allow-origin", dict(messages[0]["headers"]))

    async def test_streamed_preflight_stops_at_first_byte_over_limit(self):
        messages, receive = await self.preflight(chunks=[
            {"type": "http.request", "body": b"x" * 262144, "more_body": True},
            {"type": "http.request", "body": b"x" * 262144, "more_body": True},
            {"type": "http.request", "body": b"x", "more_body": True},
            {"type": "http.request", "body": b"unread"},
        ])
        self.assertEqual(messages[0]["status"], 413)
        self.assertEqual(receive.await_count, 3)

    async def test_exact_body_boundary_and_single_gate_execution(self):
        calls = []
        original = RequestSizeLimitMiddleware.__call__
        async def checked(instance, *args):
            calls.append(instance)
            return await original(instance, *args)
        with patch.object(RequestSizeLimitMiddleware, "__call__", checked), patch.object(
            self.limiter, "check", wraps=self.limiter.check
        ) as rate_check:
            for origin in (ORIGIN, "null"):
                messages, receive = await self.preflight(origin=origin, body=b"x" * 524288)
                self.assertEqual(messages[0]["status"], 200 if origin == ORIGIN else 400)
                self.assertEqual(receive.await_count, 1)
            self.assertEqual(len(calls), 2)
            self.assertEqual(rate_check.call_count, 2)
            self.assertTrue(all(call.kwargs == {"count_endpoint": False} for call in rate_check.call_args_list))

    async def test_preflights_never_invoke_endpoints_or_pdf_guard(self):
        with patch("main.pdf_guard") as guard, patch("main.build_graph") as graph, \
             patch("main.analyze_scenario") as analyze, patch("main.build_remediation_result") as remediate, \
             patch("main.generate_security_report") as render:
            guard.acquire.return_value = False
            for path in ("/api/report", "/api/validate", "/api/scan", "/api/scan-custom", "/api/remediate"):
                for origin in (ORIGIN, "null"):
                    messages, _ = await self.preflight(path=path, origin=origin)
                    self.assertIn(messages[0]["status"], (200, 400))
            for mocked in (guard.acquire, graph, analyze, remediate, render):
                mocked.assert_not_called()

    async def test_actual_error_responses_retain_cors_and_retry_headers(self):
        for status in (413, 422, 429, 503):
            self.now += 60
            path = "/api/report" if status == 503 else "/api/validate"
            body = b"x" * 524289 if status == 413 else b"{}" if status == 422 else None
            if status == 429:
                for _ in range(10):
                    self.limiter.check("192.0.2.1", path)
            if status == 503:
                main.pdf_guard.acquire()
                self.addCleanup(main.pdf_guard.release)
            messages, _ = await self.request(path=path, body=body, headers=[(b"origin", ORIGIN.encode())])
            self.assertEqual(messages[0]["status"], status)
            self.assert_origin(messages)
            headers = dict(messages[0]["headers"])
            self.assertEqual(headers[b"access-control-expose-headers"], b"Retry-After, X-Request-ID")
            self.assertEqual(headers[b"content-type"], b"application/json")
            if status in (429, 503):
                self.assertEqual(headers[b"retry-after"], b"60" if status == 429 else b"30")

    async def test_health_remains_available_and_size_protected(self):
        for _ in range(120):
            self.limiter.check("a", "/other")
        messages, _ = await self.request("GET", "/api/health", body=b"", headers=[(b"origin", ORIGIN.encode())])
        self.assertEqual(messages[0]["status"], 200)
        self.assert_origin(messages)
        messages, _ = await self.request("GET", "/api/health", body=b"x" * 524289)
        self.assertEqual(messages[0]["status"], 413)
        self.assertEqual(len(self.limiter.service), 120)

    async def test_non_http_scopes_pass_through(self):
        for kind in ("lifespan", "websocket"):
            downstream, receive, send = AsyncMock(), AsyncMock(), AsyncMock()
            scope = {"type": kind}
            await ProtectedCORSMiddleware(downstream)(scope, receive, send)
            downstream.assert_awaited_once_with(scope, receive, send)
            receive.assert_not_awaited()

    def test_test_harness_restores_middleware_state(self):
        middleware, stack = app.user_middleware, app.middleware_stack
        with cors_test_application([]):
            self.assertIsNot(app.user_middleware, middleware)
        self.assertIs(app.user_middleware, middleware)
        self.assertIs(app.middleware_stack, stack)


if __name__ == "__main__":
    unittest.main()
