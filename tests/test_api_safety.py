import asyncio
import copy
import io
import json
import logging
import logging.config
import subprocess
import sys
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, redirect_stderr
from pathlib import Path
from unittest.mock import AsyncMock, patch

import api_safety
import main
from rate_limiting import RateLimiter
from scenarios import load_scenario
from test_cors_api import ORIGIN, cors_test_application


@contextmanager
def configured_logs():
    names = ('', 'cloud_security', 'uvicorn', 'uvicorn.error', 'uvicorn.access')
    previous = [(logging.getLogger(name), logging.getLogger(name).handlers[:],
                 logging.getLogger(name).level, logging.getLogger(name).propagate,
                 logging.getLogger(name).disabled, logging.getLogger(name).filters[:]) for name in names]
    stream = io.StringIO()
    config = json.loads(Path('logging_config.json').read_text())
    config['handlers']['safe']['stream'] = stream
    with patch.object(api_safety, 'LOG_BUDGET', api_safety.LogBudget()):
        logging.config.dictConfig(config)
        try:
            with redirect_stderr(stream):
                yield stream
        finally:
            for logger, handlers, level, propagate, disabled, filters in previous:
                logger.handlers = handlers
                logger.filters = filters
                logger.setLevel(level)
                logger.propagate, logger.disabled = propagate, disabled


class ApiSafetyTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.stream = self.enterContext(configured_logs())
        self.enterContext(cors_test_application([ORIGIN]))
        self.enterContext(patch.object(main.app.state, 'rate_limiter', RateLimiter()))
        self.enterContext(patch.object(main, 'pdf_guard', threading.Lock()))
        self.payload = load_scenario('secure').model_dump()

    async def request(self, path='/api/validate', body=None, method='POST', origin=ORIGIN,
                      application=None, extra_headers=(), query=b'', error=None):
        body = json.dumps(self.payload).encode() if body is None else body
        headers = [(b'content-type', b'application/json'), *extra_headers]
        if origin is not None:
            headers.append((b'origin', origin.encode()))
        scope = {'type': 'http', 'asgi': {'version': '3.0'}, 'http_version': '1.1',
                 'method': method, 'scheme': 'http', 'path': path, 'raw_path': path.encode(),
                 'query_string': query, 'root_path': '', 'headers': headers,
                 'client': ('127.0.0.1', 1234), 'server': ('testserver', 80)}
        receive = AsyncMock(return_value={'type': 'http.request', 'body': body, 'more_body': False})
        send = AsyncMock()
        if error:
            with self.assertRaises(error):
                await (application or main.app)(scope, receive, send)
        else:
            await (application or main.app)(scope, receive, send)
        messages = [call.args[0] for call in send.await_args_list]
        return messages, scope, receive

    def records(self):
        return [json.loads(line) for line in self.stream.getvalue().splitlines()]

    def assert_headers(self, messages):
        self.assertEqual(sum(m['type'] == 'http.response.start' for m in messages), 1)
        raw = messages[0]['headers']
        self.assertEqual(len(raw), len(dict(raw)))
        headers = dict(raw)
        self.assertEqual(headers[b'x-content-type-options'], b'nosniff')
        self.assertEqual(headers[b'cache-control'], b'no-store')
        self.assertEqual(headers[b'referrer-policy'], b'no-referrer')
        self.assertRegex(headers[b'x-request-id'].decode(), r'^[0-9a-f]{32}$')
        self.assertNotIn(b'strict-transport-security', headers)
        self.assertNotIn(b'content-security-policy', headers)
        return headers

    async def test_unexpected_errors_are_sanitized_and_keep_active_cors(self):
        for origin in (ORIGIN, 'https://evil.test', None, 'null'):
            with self.subTest(origin=origin), patch('main.build_graph', side_effect=RuntimeError('SECRET /private/file\ntrace')):
                messages, scope, _ = await self.request(origin=origin, error=RuntimeError)
            headers = self.assert_headers(messages)
            self.assertEqual(messages[0]['status'], 500)
            self.assertEqual(json.loads(messages[1]['body']), {'detail': 'An internal server error occurred.'})
            self.assertEqual(headers.get(b'access-control-allow-origin'), ORIGIN.encode() if origin == ORIGIN else None)
            self.assertEqual(headers[b'x-request-id'].decode(), self.records()[-1]['request_id'])
            self.assertEqual(self.records()[-1]['status'], 500)
        self.assertNotIn('SECRET', self.stream.getvalue())
        self.assertNotIn('/private/file', self.stream.getvalue())

    async def test_error_cors_does_not_reenter_any_gate(self):
        with patch.object(main.app.state.rate_limiter, 'check', wraps=main.app.state.rate_limiter.check) as gate, patch('main.build_graph', side_effect=RuntimeError('secret')) as endpoint:
            messages, _, receive = await self.request(error=RuntimeError)
        self.assertEqual(gate.call_count, 1)
        self.assertEqual(receive.await_count, 1)
        self.assertEqual(endpoint.call_count, 1)
        self.assert_headers(messages)

    async def test_validation_excludes_values_and_unsafe_locations(self):
        payload = copy.deepcopy(self.payload)
        payload['nodes'][0]['public'] = {'secret': 'SECRET_VALUE'}
        payload['SECRET\n' + 'x' * 500] = {'credentials': 'SECRET_VALUE'}
        messages, _, _ = await self.request(body=json.dumps(payload).encode())
        self.assertEqual(messages[0]['status'], 422)
        errors = json.loads(messages[1]['body'])['detail']
        self.assertIn(['body', 'nodes', 0, 'public'], [e['loc'] for e in errors])
        self.assertIn(['body', '[field]'], [e['loc'] for e in errors])
        self.assertNotIn('SECRET', messages[1]['body'].decode())
        self.assertTrue(all('input' not in e and 'url' not in e and 'ctx' not in e for e in errors))
        self.assertNotIn('SECRET', self.stream.getvalue())

    def test_arbitrary_validation_exception_messages_and_context_are_replaced(self):
        errors = api_safety.sanitize_validation_errors([
            {'type': 'SECRET_TYPE', 'loc': ['body', 'bad\nfield'], 'msg': 'SECRET', 'input': 'SECRET',
             'ctx': {'error': RuntimeError('SECRET'), 'max_length': 128, 'ge': float('inf'), 'le': 10**400}},
            {'type': 'value_error', 'loc': ['body'], 'msg': 'Value error, SECRET'},
        ])
        self.assertNotIn('SECRET', json.dumps(errors))
        self.assertEqual(errors[0]['ctx'], {'max_length': 128})
        self.assertEqual(errors[1]['msg'], 'Invalid value')

    async def test_known_graph_diagnostics_remain_useful(self):
        payload = copy.deepcopy(self.payload)
        payload['nodes'].append(copy.deepcopy(payload['nodes'][0]))
        messages, _, _ = await self.request(body=json.dumps(payload).encode())
        self.assertIn('Duplicate node IDs are not allowed:', messages[1]['body'].decode())
        self.assertNotIn('input', json.loads(messages[1]['body'])['detail'][0])

    async def test_unknown_lookup_stays_404_known_load_failures_become_500(self):
        for path, body, method in (('/api/scan', b'{"scenario_id":"missing"}', 'POST'),
                                   ('/api/scenarios/missing', b'', 'GET')):
            messages, _, _ = await self.request(path, body, method)
            self.assertEqual(messages[0]['status'], 404)
            self.assertEqual(json.loads(messages[1]['body']), {'detail': 'Unknown scenario: missing'})
        for path, body, method in (('/api/scan', b'{"scenario_id":"secure"}', 'POST'),
                                   ('/api/scenarios/secure', b'', 'GET')):
            with patch('main.load_scenario', side_effect=ValueError('SECRET fixture')):
                messages, _, _ = await self.request(path, body, method, error=ValueError)
            self.assertEqual(messages[0]['status'], 500)
            self.assertNotIn(b'SECRET', messages[1]['body'])

    async def test_success_pdf_health_and_error_headers(self):
        for path, body, method, status in (
            ('/api/health', b'', 'GET', 200), ('/api/validate', None, 'POST', 200),
            ('/api/report', None, 'POST', 200), ('/missing', b'', 'GET', 404),
            ('/api/validate', b'', 'GET', 405), ('/api/validate', b'{}', 'POST', 422),
            ('/api/validate', b'x' * 524289, 'POST', 413),
        ):
            messages, _, _ = await self.request(path, body, method)
            self.assertEqual(messages[0]['status'], status)
            headers = self.assert_headers(messages)
            if path == '/api/report':
                self.assertEqual(headers[b'content-type'], b'application/pdf')
                self.assertIn(b'cloud-security-assessment.pdf', headers[b'content-disposition'])
                self.assertTrue(messages[1]['body'].startswith(b'%PDF'))
            if status == 405:
                self.assertEqual(headers[b'allow'], b'POST')

    async def test_early_rejections_keep_retry_ids_and_logging(self):
        for _ in range(10):
            main.app.state.rate_limiter.check(None, '/api/validate')
        messages, _, receive = await self.request()
        self.assertEqual(messages[0]['status'], 429)
        receive.assert_not_awaited()
        self.assertIn(b'retry-after', self.assert_headers(messages))
        self.assertEqual(self.records()[-1]['request_id'], dict(messages[0]['headers'])[b'x-request-id'].decode())
        main.pdf_guard.acquire()
        try:
            messages, _, _ = await self.request('/api/report')
        finally:
            main.pdf_guard.release()
        self.assertEqual(messages[0]['status'], 503)
        self.assertEqual(self.assert_headers(messages)[b'retry-after'], b'30')
        self.assertEqual(self.records()[-1]['level'], 'WARNING')

    async def test_concurrent_request_ids_ignore_client_values(self):
        results = await asyncio.gather(*(self.request(extra_headers=[(b'x-request-id', b'ATTACKER')]) for _ in range(8)))
        ids = [self.assert_headers(result[0])[b'x-request-id'].decode() for result in results]
        self.assertEqual(len(set(ids)), 8)
        self.assertEqual(set(ids), {r['request_id'] for r in self.records()})
        self.assertNotIn('ATTACKER', self.stream.getvalue())

    async def test_logs_do_not_include_query_headers_or_identifiers(self):
        await self.request('/api/scenarios/SECRET', b'', 'GET', query=b'token=SECRET',
                           extra_headers=[(b'authorization', b'SECRET'), (b'cookie', b'SECRET')])
        record = self.records()[0]
        self.assertEqual(record['route'], '/api/scenarios/{scenario_id}')
        self.assertGreaterEqual(record['duration_ms'], 0)
        self.assertNotIn('SECRET', self.stream.getvalue())

    async def test_health_logging_is_quiet_but_failures_are_visible(self):
        await self.request('/api/health', b'', 'GET')
        self.assertEqual(self.records(), [])
        await self.request('/api/health', b'x' * 524289, 'GET')
        self.assertEqual(self.records()[0]['status'], 413)

    async def test_logging_failures_do_not_change_requests_or_original_errors(self):
        handler = logging.getLogger('cloud_security').handlers[0]
        for target, name in ((handler.formatter, 'format'), (handler.filters[0], 'filter'), (handler.stream, 'write')):
            with patch.object(target, name, side_effect=RuntimeError('LOG FAILURE')):
                messages, _, _ = await self.request()
                self.assertEqual(messages[0]['status'], 200)
                with patch('main.build_remediation_result', side_effect=ValueError('ORIGINAL')):
                    # Fresh admission preserves report spacing while exercising guard release.
                    with patch.object(main.app.state, 'rate_limiter', RateLimiter()):
                        messages, _, _ = await self.request('/api/report', error=ValueError)
                self.assertEqual(messages[0]['status'], 500)
                self.assertFalse(main.pdf_guard.locked())

    async def test_partial_response_is_not_replaced(self):
        async def partial(scope, receive, send):
            await send({'type': 'http.response.start', 'status': 200, 'headers': []})
            await send({'type': 'http.response.body', 'body': b'partial', 'more_body': True})
            raise RuntimeError('SECRET')
        from starlette.middleware.errors import ServerErrorMiddleware
        wrapped = ServerErrorMiddleware(api_safety.RequestSafetyMiddleware(partial), handler=main.internal_error_response)
        # The real app supplies scope['app']; retain it for its registered error handler.
        async def application(scope, receive, send):
            scope['app'] = main.app
            await wrapped(scope, receive, send)
        messages, _, _ = await self.request(application=application, error=RuntimeError)
        self.assertEqual(len(messages), 2)
        self.assertEqual(messages[0]['status'], 200)
        self.assertEqual(self.records()[-1]['outcome'], 'failed')

    async def test_cancellation_and_non_http_scopes_propagate(self):
        async def cancelled(scope, receive, send):
            raise asyncio.CancelledError()
        messages, _, _ = await self.request(application=api_safety.RequestSafetyMiddleware(cancelled), error=asyncio.CancelledError)
        self.assertEqual(messages, [])
        self.assertEqual(self.records()[-1]['outcome'], 'cancelled')
        downstream = AsyncMock()
        await api_safety.RequestSafetyMiddleware(downstream)({'type': 'lifespan'}, AsyncMock(), AsyncMock())
        downstream.assert_awaited_once()

    async def test_preflight_headers_spacing_and_aggregate_accounting(self):
        for origin in (ORIGIN, 'null'):
            messages, _, _ = await self.request('/api/report', b'', 'OPTIONS', origin,
                extra_headers=[(b'access-control-request-method', b'POST')])
            headers = self.assert_headers(messages)
            self.assertEqual(headers[b'access-control-max-age'], b'600')
            self.assertEqual(messages[0]['status'], 200 if origin == ORIGIN else 400)
        self.assertEqual(len(main.app.state.rate_limiter.service), 2)
        self.assertEqual(len(main.app.state.rate_limiter.unknown), 2)
        self.assertFalse(main.app.state.rate_limiter.unknown_endpoints)
        messages, _, _ = await self.request('/api/report')
        self.assertEqual(messages[0]['status'], 200)


    async def test_malformed_json_and_bounds_preserve_safe_metadata(self):
        messages, _, _ = await self.request(body=b'{"SECRET":')
        self.assertEqual(messages[0]['status'], 422)
        self.assertNotIn(b'SECRET', messages[1]['body'])
        payload = copy.deepcopy(self.payload)
        payload['name'] = 'x' * 513
        messages, _, _ = await self.request(body=json.dumps(payload).encode())
        error = json.loads(messages[1]['body'])['detail'][0]
        self.assertEqual(error['type'], 'string_too_long')
        self.assertEqual(error['ctx'], {'max_length': 512})
        self.assertEqual(error['loc'], ['body', 'name'])

    async def test_pdf_render_failure_logs_safely_and_releases_guard(self):
        with patch('main.generate_security_report', side_effect=RuntimeError('SECRET renderer')):
            messages, _, _ = await self.request('/api/report', error=RuntimeError)
        self.assertEqual(messages[0]['status'], 500)
        self.assertFalse(main.pdf_guard.locked())
        self.assertNotIn('SECRET', self.stream.getvalue())
        with patch.object(main.app.state, 'rate_limiter', RateLimiter()):
            messages, _, _ = await self.request('/api/report')
        self.assertEqual(messages[0]['status'], 200)

    async def test_logger_failure_preserves_cancellation(self):
        async def cancelled(scope, receive, send):
            raise asyncio.CancelledError()
        with patch.object(logging.getLogger('cloud_security'), 'log', side_effect=RuntimeError('logging')):
            messages, _, _ = await self.request(application=api_safety.RequestSafetyMiddleware(cancelled), error=asyncio.CancelledError)
        self.assertEqual(messages, [])

    def test_project_location_omits_absolute_path(self):
        # Only project filenames and numeric line numbers may pass the formatter.
        api_safety.safe_log({'request_id': 'b' * 32, 'location': '/private/SECRET.py:12'}, logging.ERROR)
        self.assertNotIn('location', self.records()[0])
        self.assertNotIn('SECRET', self.stream.getvalue())


class LoggingConfigurationTests(unittest.TestCase):
    def test_actual_configuration_redacts_and_shares_budgets_without_propagation(self):
        with configured_logs() as stream:
            now = [0.0]
            with patch.object(api_safety, 'LOG_BUDGET', api_safety.LogBudget(clock=lambda: now[0])):
                for _ in range(65):
                    logging.getLogger('uvicorn').info('SECRET %s', 'SECRET')
                for _ in range(25):
                    logging.getLogger('uvicorn.error').warning('SECRET')
                for _ in range(15):
                    try:
                        raise ValueError('SECRET')
                    except ValueError:
                        logging.getLogger('uvicorn.error').exception('SECRET %s', 'SECRET')
                logging.getLogger('uvicorn.access').critical('SECRET query')
                api_safety.safe_log({'request_id': 'a' * 32, 'status': 500}, logging.ERROR)
                records = [json.loads(line) for line in stream.getvalue().splitlines()]
                self.assertEqual(len(records), 90)
                self.assertEqual([sum(r['level'] == level for r in records) for level in ('INFO', 'WARNING', 'ERROR')], [60, 20, 10])
                self.assertNotIn('SECRET', stream.getvalue())
                now[0] = 60
                logging.getLogger('uvicorn.error').error('SECRET')
                self.assertEqual(json.loads(stream.getvalue().splitlines()[-1])['suppressed_count'], 6)
                self.assertEqual(len(api_safety.LOG_BUDGET.windows), 3)
                for name in ('cloud_security', 'uvicorn', 'uvicorn.error', 'uvicorn.access'):
                    self.assertFalse(logging.getLogger(name).propagate)
                self.assertEqual(logging.getLogger('uvicorn.access').handlers, [])

    def test_budget_is_thread_safe_and_counters_saturate(self):
        budget = api_safety.LogBudget(clock=lambda: 0)
        with ThreadPoolExecutor(max_workers=8) as executor:
            results = list(executor.map(lambda _: budget.admit(logging.ERROR), range(100)))
        self.assertEqual(sum(value is not None for value in results), 10)
        budget.windows['ERROR'] = (0, 10, 2147483647)
        self.assertIsNone(budget.admit(logging.ERROR))
        self.assertEqual(budget.windows['ERROR'][2], 2147483647)

    def test_uvicorn_config_loads_real_handlers_and_disables_access(self):
        script = '''
import logging
import uvicorn
import api_safety
config = uvicorn.Config("main:app", log_config="logging_config.json", access_log=False, server_header=False, workers=1, proxy_headers=False)
assert not config.access_log and not config.server_header
assert not logging.getLogger("uvicorn.access").handlers
for name in ("uvicorn", "uvicorn.error", "cloud_security"):
    logger = logging.getLogger(name)
    assert not logger.propagate
    assert len(logger.handlers) == 1
    handler = logger.handlers[0]
    assert isinstance(handler, api_safety.SafeStreamHandler)
    assert isinstance(handler.formatter, api_safety.SafeJsonFormatter)
    assert isinstance(handler.filters[0], api_safety.SafeLogFilter)
try:
    raise ValueError("SECRET")
except ValueError:
    logging.getLogger("uvicorn.error").exception("SECRET %s", "SECRET")
'''
        result = subprocess.run([sys.executable, '-B', '-c', script], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn('SECRET', result.stderr)
        self.assertEqual(json.loads(result.stderr)['event'], 'server_error')


if __name__ == '__main__':
    unittest.main()
