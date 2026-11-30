import asyncio
import copy
import json
import shutil
import subprocess
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor

from rate_limit_test_support import isolate_rate_limits
from unittest.mock import ANY, Mock, call, patch

from fastapi.testclient import TestClient
import fastapi.routing

import main
from main import app
from rate_limiting import RateLimiter
from scenarios import load_scenario


PDFTOTEXT = shutil.which("pdftotext")


def extract_pdf_text(content: bytes) -> str:
    if PDFTOTEXT is None:
        raise unittest.SkipTest("pdftotext is not available")

    with tempfile.NamedTemporaryFile(suffix=".pdf") as pdf_file:
        pdf_file.write(content)
        pdf_file.flush()
        result = subprocess.run(
            [PDFTOTEXT, pdf_file.name, "-"],
            check=True,
            capture_output=True,
            text=True,
        )
    return result.stdout


class ReportApiTests(unittest.TestCase):
    client = TestClient(app)

    def setUp(self) -> None:
        isolate_rate_limits(self)
        self.vulnerable_scenario = {
            "id": "report-vulnerable",
            "name": "Report vulnerable infrastructure",
            "description": "Contains a removable exposure and a residual path.",
            "nodes": [
                {
                    "id": "internet",
                    "name": "Internet",
                    "type": "internet",
                    "public": True,
                    "sensitive": False,
                },
                {
                    "id": "web-server",
                    "name": "Web server",
                    "type": "compute",
                    "public": True,
                    "sensitive": False,
                },
                {
                    "id": "database",
                    "name": "Private database",
                    "type": "database",
                    "public": False,
                    "sensitive": True,
                },
            ],
            "edges": [
                {
                    "source": "internet",
                    "target": "web-server",
                    "protocol": "TCP",
                    "port": 22,
                    "reason": "Public SSH",
                },
                {
                    "source": "internet",
                    "target": "web-server",
                    "protocol": "TCP",
                    "port": 443,
                    "reason": "Public HTTPS",
                },
                {
                    "source": "web-server",
                    "target": "database",
                    "protocol": "TCP",
                    "port": 5432,
                    "reason": "Application database access",
                },
            ],
        }
        self.secure_scenario = {
            "id": "report-secure",
            "name": "Report secure infrastructure",
            "description": "Contains no supported security findings.",
            "nodes": [
                {
                    "id": "internet",
                    "name": "Internet",
                    "type": "internet",
                    "public": True,
                    "sensitive": False,
                },
                {
                    "id": "web-server",
                    "name": "Web server",
                    "type": "compute",
                    "public": True,
                    "sensitive": False,
                },
            ],
            "edges": [
                {
                    "source": "internet",
                    "target": "web-server",
                    "protocol": "TCP",
                    "port": 443,
                    "reason": "Public HTTPS",
                }
            ],
        }

    def test_valid_scenario_returns_pdf_attachment(self) -> None:
        response = self.client.post(
            "/api/report", json=self.vulnerable_scenario
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers["content-type"], "application/pdf")
        self.assertIn("attachment", response.headers["content-disposition"])
        self.assertIn(".pdf", response.headers["content-disposition"])
        self.assertTrue(response.content.startswith(b"%PDF"))

    def test_invalid_scenario_returns_unprocessable_entity(self) -> None:
        invalid_scenario = copy.deepcopy(self.vulnerable_scenario)
        del invalid_scenario["nodes"][0]["name"]

        response = self.client.post("/api/report", json=invalid_scenario)

        self.assertEqual(response.status_code, 422)
        self.assertIn("Field required", response.text)

    @unittest.skipUnless(PDFTOTEXT, "pdftotext is not available")
    def test_vulnerable_report_contains_findings_changes_and_residuals(self) -> None:
        response = self.client.post(
            "/api/report", json=self.vulnerable_scenario
        )

        text = extract_pdf_text(response.content)
        self.assertIn("Initial Security Findings", text)
        self.assertIn("accepts SSH connections directly from the Internet", text)
        self.assertIn("Proposed Security Changes", text)
        self.assertIn("remove connection", text)
        self.assertIn("Residual risks remain", text)
        self.assertIn("TCP/443", text)
        self.assertIn("TCP/5432", text)
        self.assertIn("potential network reachability", text)

    @unittest.skipUnless(PDFTOTEXT, "pdftotext is not available")
    def test_secure_report_contains_empty_states(self) -> None:
        response = self.client.post("/api/report", json=self.secure_scenario)

        text = extract_pdf_text(response.content)
        self.assertIn("No initial security findings were detected", text)
        self.assertIn("No security changes were proposed", text)
        self.assertIn("No detected risks remain", text)
        self.assertIn("No residual findings remain", text)
        self.assertIn("No remaining potential attack paths were detected", text)

    @unittest.skipUnless(PDFTOTEXT, "pdftotext is not available")
    def test_parallel_connections_are_all_included(self) -> None:
        scenario = copy.deepcopy(self.vulnerable_scenario)
        scenario["edges"].insert(
            2,
            {
                "source": "internet",
                "target": "web-server",
                "protocol": "TCP",
                "port": 80,
                "reason": "Public HTTP redirect",
            },
        )

        response = self.client.post("/api/report", json=scenario)

        text = extract_pdf_text(response.content)
        self.assertIn("TCP/80", text)
        self.assertIn("Public HTTP redirect", text)
        self.assertIn("TCP/443", text)
        self.assertIn("Public HTTPS", text)

    def test_original_configuration_remains_unchanged(self) -> None:
        original = copy.deepcopy(self.vulnerable_scenario)

        response = self.client.post(
            "/api/report", json=self.vulnerable_scenario
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(self.vulnerable_scenario, original)

    def test_runs_one_remediation_and_two_analyses(self) -> None:
        calls = Mock()
        with (
            patch(
                "main.analyze_scenario", wraps=main.analyze_scenario
            ) as analyze,
            patch(
                "main.remediate_scenario", wraps=main.remediate_scenario
            ) as remediate,
            patch(
                "main.explain_residual_risks",
                wraps=main.explain_residual_risks,
            ) as explain,
            patch(
                "main.generate_security_report",
                wraps=main.generate_security_report,
            ) as generate,
        ):
            calls.attach_mock(analyze, "analyze")
            calls.attach_mock(remediate, "remediate")
            calls.attach_mock(explain, "explain")
            calls.attach_mock(generate, "generate")

            response = self.client.post(
                "/api/report", json=self.vulnerable_scenario
            )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(analyze.call_count, 2)
        self.assertEqual(remediate.call_count, 1)
        self.assertEqual(explain.call_count, 1)
        self.assertEqual(generate.call_count, 1)
        self.assertEqual(
            calls.mock_calls,
            [
                call.analyze(ANY),
                call.remediate(ANY),
                call.analyze(ANY),
                call.explain(ANY, ANY, ANY),
                call.generate(ANY, ANY),
            ],
        )

    def test_long_content_and_multiple_findings_generate_successfully(self) -> None:
        scenario = copy.deepcopy(self.vulnerable_scenario)
        scenario["name"] = "Cloud <Production> & Security Review"
        scenario["description"] = "Long <assessment> & description. " * 300
        scenario["nodes"][1]["name"] = "Web server with a long name " * 8
        scenario["edges"][1]["reason"] = "Required HTTPS traffic. " * 30

        response = self.client.post("/api/report", json=scenario)

        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.content.startswith(b"%PDF"))
        self.assertGreater(len(response.content), 1000)


class ReportAdmissionTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self.requests = 0
        for target, name, value in (
            (app.state, "rate_limiter", RateLimiter(clock=lambda: 0)),
            (app.state, "trust_client_address", True),
            (main, "pdf_guard", threading.Lock()),
        ):
            replacement = patch.object(target, name, value)
            replacement.start()
            self.addCleanup(replacement.stop)

    async def request(self):
        self.requests += 1
        scope = {
            "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1",
            "method": "POST", "scheme": "http", "path": "/api/report",
            "raw_path": b"/api/report", "query_string": b"", "root_path": "",
            "headers": [(b"content-type", b"application/json")],
            "client": (f"192.0.2.{self.requests}", 12345), "server": ("testserver", 80),
        }
        body = json.dumps(load_scenario("secure").model_dump()).encode()
        messages = []
        async def receive():
            return {"type": "http.request", "body": body}
        async def send(message):
            messages.append(message)
        await app(scope, receive, send)
        return messages

    def assert_busy(self, messages) -> None:
        self.assertEqual(messages[0]["status"], 503)
        self.assertEqual(dict(messages[0]["headers"])[b"retry-after"], b"30")
        self.assertEqual(json.loads(messages[1]["body"]), {
            "detail": "A security report is already being generated. Please retry later."
        })

    async def exercise_active_report(self, cancel: bool) -> None:
        loop = asyncio.get_running_loop()
        entered, finished = asyncio.Event(), asyncio.Event()
        release = threading.Event()
        original = main.generate_security_report
        active = 0
        maximum = 0
        calls = 0
        def generate(*args):
            nonlocal active, maximum, calls
            active += 1
            maximum = max(maximum, active)
            calls += 1
            first = calls == 1
            try:
                if first:
                    loop.call_soon_threadsafe(entered.set)
                    if not release.wait(timeout=5):
                        raise RuntimeError("Test release timeout")
                return original(*args)
            finally:
                active -= 1
        # Signal after the synchronous endpoint's finally has released its guard.
        original_close = main.ReportReservation.close
        def close(reservation, expected):
            original_close(reservation, expected)
            if expected == "running":
                loop.call_soon_threadsafe(finished.set)
        with patch("main.generate_security_report", side_effect=generate), patch.object(
            main.ReportReservation, "close", close
        ):
            first_task = asyncio.create_task(self.request())
            try:
                await asyncio.wait_for(entered.wait(), timeout=5)
                if cancel:
                    first_task.cancel()
                    with self.assertRaises(asyncio.CancelledError):
                        await first_task
                self.assertTrue(main.pdf_guard.locked())
                second = await asyncio.wait_for(self.request(), timeout=5)
                self.assert_busy(second)
                self.assertEqual(calls, 1)
                self.assertEqual(active, 1)
            finally:
                release.set()
                await asyncio.wait_for(finished.wait(), timeout=5)
                if not first_task.cancelled():
                    first = await asyncio.wait_for(first_task, timeout=5)
                    self.assertEqual(first[0]["status"], 200)
            later = await self.request()
            self.assertEqual(later[0]["status"], 200)
            self.assertTrue(later[1]["body"].startswith(b"%PDF"))
            self.assertEqual(maximum, 1)
            self.assertFalse(main.pdf_guard.locked())

    async def test_busy_report_rejects_immediately_and_success_releases(self):
        await self.exercise_active_report(cancel=False)

    async def test_cancellation_during_rendering_keeps_guard_until_worker_finishes(self):
        await self.exercise_active_report(cancel=True)

    async def test_analysis_and_render_failures_release_guard(self):
        for function in ("build_remediation_result", "generate_security_report"):
            with self.subTest(function=function):
                with patch("main." + function, side_effect=RuntimeError("generation failed")):
                    with self.assertRaisesRegex(RuntimeError, "generation failed"):
                        await self.request()
                self.assertFalse(main.pdf_guard.locked())
                later = await self.request()
                self.assertEqual(later[0]["status"], 200)
                self.assertTrue(later[1]["body"].startswith(b"%PDF"))

    async def test_cancel_before_start_blocks_delayed_worker_and_stale_cleanup(self):
        scheduled = asyncio.Event()
        never = asyncio.Event()
        captured = {}
        original_dispatch = fastapi.routing.run_in_threadpool
        async def pause_dispatch(func, *args, **kwargs):
            if kwargs.get("function") is main.create_security_report:
                captured.update(kwargs["arguments"])
                scheduled.set()
                await never.wait()
            return await original_dispatch(func, *args, **kwargs)
        with patch("fastapi.routing.run_in_threadpool", side_effect=pause_dispatch):
            task = asyncio.create_task(self.request())
            try:
                await asyncio.wait_for(scheduled.wait(), timeout=5)
            finally:
                task.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await task
        stale = captured["reservation"]
        self.assertEqual(stale.state, "closed")
        self.assertFalse(main.pdf_guard.locked())

        loop = asyncio.get_running_loop()
        entered = asyncio.Event()
        release = threading.Event()
        original_analysis = main.build_remediation_result
        def analysis(scenario):
            loop.call_soon_threadsafe(entered.set)
            if not release.wait(timeout=5):
                raise RuntimeError("Test release timeout")
            return original_analysis(scenario)
        with patch("main.build_remediation_result", side_effect=analysis) as analyze:
            newer = asyncio.create_task(self.request())
            try:
                await asyncio.wait_for(entered.wait(), timeout=5)
                for _ in range(2):
                    stale.close("pending")
                    stale.close("running")
                self.assertTrue(main.pdf_guard.locked())
                with self.assertRaises(main.HTTPException):
                    await asyncio.to_thread(main.create_security_report, **captured)
                self.assertEqual(analyze.call_count, 1)
                self.assert_busy(await self.request())
            finally:
                release.set()
                result = await asyncio.wait_for(newer, timeout=5)
            self.assertEqual(result[0]["status"], 200)
            self.assertFalse(main.pdf_guard.locked())

    async def test_worker_start_and_dependency_cleanup_race_safely(self):
        original_dispatch = fastapi.routing.run_in_threadpool
        async def race_dispatch(func, *args, **kwargs):
            if kwargs.get("function") is not main.create_security_report:
                return await original_dispatch(func, *args, **kwargs)
            arguments = kwargs["arguments"]
            reservation = arguments["reservation"]
            def race():
                barrier = threading.Barrier(2)
                def start():
                    barrier.wait(timeout=5)
                    return main.create_security_report(**arguments)
                def cleanup():
                    barrier.wait(timeout=5)
                    reservation.close("pending")
                with ThreadPoolExecutor(max_workers=2) as pool:
                    worker = pool.submit(start)
                    cleaner = pool.submit(cleanup)
                    cleaner.result(timeout=5)
                    return worker.result(timeout=5)
            return await asyncio.to_thread(race)
        with patch("fastapi.routing.run_in_threadpool", side_effect=race_dispatch):
            for _ in range(10):
                result = await self.request()
                self.assertIn(result[0]["status"], (200, 503))
                self.assertFalse(main.pdf_guard.locked())
        self.assertEqual((await self.request())[0]["status"], 200)


if __name__ == "__main__":
    unittest.main()
