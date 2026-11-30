import asyncio
import json
import unittest

from rate_limit_test_support import isolate_rate_limits
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient
from starlette.responses import Response

from main import MAX_REQUEST_BODY_BYTES, RequestSizeLimitMiddleware, app
from scenarios import load_scenario


class RequestSizeLimitTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        isolate_rate_limits(self)

    async def invoke(self, application, messages, headers=(), path="/", method="POST"):
        scope = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": method,
            "scheme": "http",
            "path": path,
            "raw_path": path.encode(),
            "query_string": b"",
            "root_path": "",
            "headers": list(headers),
            "client": ("127.0.0.1", 12345),
            "server": ("testserver", 80),
        }
        receive = AsyncMock(side_effect=messages)
        sent = []

        async def send(message):
            sent.append(message)

        await application(scope, receive, send)
        return sent, receive

    def assert_rejected(self, sent):
        self.assertEqual(
            [message["type"] for message in sent],
            ["http.response.start", "http.response.body"],
        )
        self.assertEqual(sent[0]["status"], 413)
        self.assertEqual(dict(sent[0]["headers"])[b"content-type"], b"application/json")
        self.assertEqual(
            json.loads(sent[1]["body"]),
            {"detail": "Request body exceeds the maximum size of 524288 bytes."},
        )
        self.assertFalse(sent[1].get("more_body", False))

    async def test_oversized_content_length_rejects_without_receiving(self):
        for length in (b"524289", b"000524289", b"9" * 5000):
            with self.subTest(length=length[:20]):
                downstream = AsyncMock()
                sent, receive = await self.invoke(
                    RequestSizeLimitMiddleware(downstream), [],
                    headers=[(b"content-length", length)],
                )
                self.assert_rejected(sent)
                receive.assert_not_awaited()
                downstream.assert_not_awaited()

    async def test_missing_content_length_cannot_bypass_limit(self):
        downstream = AsyncMock()
        sent, receive = await self.invoke(
            RequestSizeLimitMiddleware(downstream),
            [{"type": "http.request", "body": b"x" * 524289}],
        )
        self.assert_rejected(sent)
        self.assertEqual(receive.await_count, 1)
        downstream.assert_not_awaited()

    async def test_invalid_or_understated_content_length_cannot_bypass_limit(self):
        for length in (b"invalid", b"", b"-1", b"0", b"1", b"524288"):
            with self.subTest(length=length):
                downstream = AsyncMock()
                sent, receive = await self.invoke(
                    RequestSizeLimitMiddleware(downstream),
                    [{"type": "http.request", "body": b"x" * 524289}],
                    headers=[(b"content-length", length)],
                )
                self.assert_rejected(sent)
                self.assertEqual(receive.await_count, 1)
                downstream.assert_not_awaited()

    async def test_multichunk_stops_at_first_byte_over_limit(self):
        downstream = AsyncMock()
        sent, receive = await self.invoke(
            RequestSizeLimitMiddleware(downstream),
            [
                {"type": "http.request", "body": b"x" * 262144, "more_body": True},
                {"type": "http.request", "body": b"y" * 262144, "more_body": True},
                {"type": "http.request", "body": b"z", "more_body": True},
                {"type": "http.request", "body": b"unread"},
            ],
        )
        self.assert_rejected(sent)
        self.assertEqual(receive.await_count, 3)
        downstream.assert_not_awaited()

    async def test_exact_boundary_is_accepted_and_replayed(self):
        self.assertEqual(MAX_REQUEST_BODY_BYTES, 524288)
        payload = b"x" * 524288
        downstream = AsyncMock()
        for headers in ([], [(b"content-length", b"000524288")]):
            with self.subTest(headers=headers):
                downstream.reset_mock()
                sent, receive = await self.invoke(
                    RequestSizeLimitMiddleware(downstream),
                    [{"type": "http.request", "body": payload}], headers=headers,
                )
                downstream.assert_awaited_once()
                replay = downstream.call_args.args[1]
                self.assertEqual(await replay(), {
                    "type": "http.request", "body": payload, "more_body": False,
                })
                self.assertEqual(receive.await_count, 1)
                self.assertEqual(sent, [])

    async def test_multibyte_characters_are_counted_as_bytes(self):
        payload = ("é" * 262145).encode("utf-8")
        self.assertLess(len(payload.decode("utf-8")), 524288)
        downstream = AsyncMock()
        sent, _ = await self.invoke(
            RequestSizeLimitMiddleware(downstream),
            [{"type": "http.request", "body": payload}],
        )
        self.assert_rejected(sent)
        downstream.assert_not_awaited()

    async def test_accepted_chunks_replay_once_then_preserve_disconnect(self):
        downstream = AsyncMock()
        disconnect = {"type": "http.disconnect"}
        sent, receive = await self.invoke(
            RequestSizeLimitMiddleware(downstream),
            [
                {"type": "http.request", "body": b"first", "more_body": True},
                {"type": "http.request", "body": b"", "more_body": True},
                {"type": "http.request", "body": b"second"},
                disconnect,
            ],
        )
        self.assertEqual(receive.await_count, 3)
        replay = downstream.call_args.args[1]
        self.assertEqual(await replay(), {
            "type": "http.request", "body": b"firstsecond", "more_body": False,
        })
        self.assertEqual(receive.await_count, 3)
        self.assertIs(await replay(), disconnect)
        self.assertEqual(receive.await_count, 4)
        self.assertEqual(sent, [])

    async def test_malformed_and_negative_lengths_allow_small_bodies(self):
        for length in (b"invalid", b"", b"-1"):
            with self.subTest(length=length):
                downstream = AsyncMock()
                sent, _ = await self.invoke(
                    RequestSizeLimitMiddleware(downstream),
                    [{"type": "http.request", "body": b"ok"}],
                    headers=[(b"content-length", length)],
                )
                downstream.assert_awaited_once()
                self.assertEqual(sent, [])

    async def test_oversized_validate_never_reaches_build_graph(self):
        for headers in ([], [(b"content-length", b"524289")]):
            with self.subTest(headers=headers), patch("main.build_graph") as build:
                sent, _ = await self.invoke(
                    app, [{"type": "http.request", "body": b"x" * 524289}],
                    headers=headers, path="/api/validate",
                )
                self.assert_rejected(sent)
                build.assert_not_called()

    async def test_bodyless_endpoint_still_rejects_oversized_body(self):
        sent, _ = await self.invoke(
            app, [{"type": "http.request", "body": b"x" * 524289}],
            path="/api/health", method="GET",
        )
        self.assert_rejected(sent)

    async def test_limit_applies_to_all_methods_and_api_routes(self):
        for method in ("GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"):
            for path in (
                "/api/health", "/api/scenarios/secure", "/api/validate", "/api/scan",
                "/api/scan-custom", "/api/remediate", "/api/report", "/missing",
            ):
                with self.subTest(method=method, path=path):
                    sent, receive = await self.invoke(
                        app, [], headers=[(b"content-length", b"524289")],
                        path=path, method=method,
                    )
                    self.assert_rejected(sent)
                    receive.assert_not_awaited()

    async def test_sequential_requests_have_independent_counters(self):
        downstream = AsyncMock()
        middleware = RequestSizeLimitMiddleware(downstream)
        for size in (524288, 524289, 524288):
            with self.subTest(size=size):
                downstream.reset_mock()
                sent, _ = await self.invoke(
                    middleware, [{"type": "http.request", "body": b"x" * size}],
                )
                if size > 524288:
                    self.assert_rejected(sent)
                    downstream.assert_not_awaited()
                else:
                    downstream.assert_awaited_once()
                    self.assertEqual(sent, [])

    async def test_concurrent_requests_have_independent_counters(self):
        ready = asyncio.Event()
        started = 0

        async def echo(scope, receive, send):
            message = await receive()
            await Response(message["body"])(scope, receive, send)

        middleware = RequestSizeLimitMiddleware(echo)

        async def run_request(chunk):
            nonlocal started
            calls = 0
            sent = []

            async def receive():
                nonlocal calls, started
                calls += 1
                if calls == 1:
                    return {"type": "http.request", "body": chunk, "more_body": True}
                if calls == 2:
                    started += 1
                    if started == 2:
                        ready.set()
                    await ready.wait()
                    return {"type": "http.request", "body": chunk}
                self.fail("Unexpected extra receive")

            async def send(message):
                sent.append(message)

            await middleware({"type": "http", "headers": []}, receive, send)
            self.assertEqual(calls, 2)
            return sent

        results = await asyncio.wait_for(
            asyncio.gather(run_request(b"a" * 262144), run_request(b"b" * 262145)),
            timeout=5,
        )
        self.assertEqual(results[0][0]["status"], 200)
        self.assertEqual(results[0][1]["body"], b"a" * 524288)
        self.assert_rejected(results[1])

    async def test_interrupted_upload_does_not_invoke_downstream(self):
        for prefix in ([], [{"type": "http.request", "body": b"part", "more_body": True}]):
            with self.subTest(prefix=prefix):
                downstream = AsyncMock()
                sent, receive = await self.invoke(
                    RequestSizeLimitMiddleware(downstream),
                    prefix + [{"type": "http.disconnect"}],
                )
                downstream.assert_not_awaited()
                self.assertEqual(receive.await_count, len(prefix) + 1)
                self.assertEqual(sent, [])

    async def test_non_http_scopes_pass_through_unchanged(self):
        for scope_type in ("lifespan", "websocket"):
            with self.subTest(scope_type=scope_type):
                scope = {"type": scope_type}
                receive, send, downstream = AsyncMock(), AsyncMock(), AsyncMock()
                await RequestSizeLimitMiddleware(downstream)(scope, receive, send)
                downstream.assert_awaited_once_with(scope, receive, send)
                self.assertIs(downstream.call_args.args[0], scope)
                receive.assert_not_awaited()
                send.assert_not_awaited()


class RequestSizeLimitApiTests(unittest.TestCase):
    def setUp(self) -> None:
        isolate_rate_limits(self)

    client = TestClient(app)

    def test_normal_valid_json_remains_functional(self):
        scenario = load_scenario("secure").model_dump()
        response = self.client.post("/api/validate", json=scenario)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["summary"], {
            "total_resources": len(scenario["nodes"]),
            "total_edges": len(scenario["edges"]),
        })

    def test_bodyless_gets_and_health_remain_functional(self):
        response = self.client.get("/api/health")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), {"status": "ok"})
        response = self.client.get("/api/scenarios/secure")
        self.assertEqual(response.status_code, 200)
        self.assertIn("nodes", response.json())


if __name__ == "__main__":
    unittest.main()
