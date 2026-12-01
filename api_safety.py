"""HTTP response hygiene and bounded, data-minimizing stream logging."""
import json
import logging
import math
import re
from datetime import datetime, timezone
from pathlib import Path
from threading import Lock
from time import monotonic
from uuid import uuid4

from starlette.datastructures import MutableHeaders


SCHEMA_FIELDS = frozenset('body query path header cookie id name description nodes edges type public sensitive source target protocol port reason scenario_id unexpected'.split())
NUMERIC_CONTEXT = frozenset(('max_length', 'min_length', 'ge', 'gt', 'le', 'lt', 'actual_length'))
MESSAGES = {
    'missing': 'Field required', 'extra_forbidden': 'Extra inputs are not permitted',
    'string_type': 'Input should be a valid string', 'bool_type': 'Input should be a valid boolean',
    'bool_parsing': 'Input should be a valid boolean', 'int_type': 'Input should be a valid integer',
    'int_parsing': 'Input should be a valid integer', 'int_from_float': 'Input should be a valid integer',
    'list_type': 'Input should be a valid list', 'model_type': 'Input should be a valid object',
    'model_attributes_type': 'Input should be a valid object', 'literal_error': 'Input is not an allowed value',
    'json_invalid': 'Invalid JSON', 'string_too_long': 'String exceeds the maximum length',
    'too_long': 'Collection exceeds the maximum length', 'greater_than_equal': 'Value is below the minimum',
    'less_than_equal': 'Value exceeds the maximum',
}
ROUTES = frozenset(('/api/health', '/api/scan', '/api/validate', '/api/scan-custom', '/api/remediate', '/api/report', '/docs', '/redoc', '/openapi.json', '/docs/oauth2-redirect'))
METHODS = frozenset(('GET', 'POST', 'OPTIONS', 'HEAD', 'PUT', 'PATCH', 'DELETE'))
PROJECT_FILES = frozenset(('main.py', 'api_safety.py', 'models.py', 'scenarios.py', 'pdf_report.py', 'rate_limiting.py', 'graph_builder.py', 'attack_paths.py', 'security_rules.py', 'remediation.py', 'risk_explanations.py'))
ROOT = Path(__file__).resolve().parent
LOGGER = logging.getLogger('cloud_security')
LOGGER.addHandler(logging.NullHandler())
LOGGER.propagate = False


def diagnostic(value, limit=128):
    """Bound diagnostic text and visibly escape control/non-ASCII characters."""
    return value[:limit].encode('unicode_escape').decode('ascii')[:limit]


def sanitize_validation_errors(errors):
    result = []
    for error in errors:
        kind = error.get('type')
        message = MESSAGES.get(kind, 'Invalid value')
        if kind == 'value_error':
            original = error.get('msg', '')
            for prefix in ('Value error, Duplicate node IDs are not allowed: ',
                           'Value error, Edges reference nonexistent node IDs: '):
                if isinstance(original, str) and original.startswith(prefix):
                    message = prefix + diagnostic(original[len(prefix):], 384)
                    break
        safe_type = kind if kind in MESSAGES or kind == 'value_error' else 'validation_error'
        location = []
        for part in error.get('loc', ())[:10]:
            if type(part) is int and 0 <= part <= 524288:
                location.append(part)
            elif isinstance(part, str):
                # Unknown keys may themselves contain secrets; expose only short identifiers.
                location.append(part if part in SCHEMA_FIELDS or re.fullmatch(r'[A-Za-z_][A-Za-z_0-9]{0,31}', part) else '[field]')
            else:
                location.append('[field]')
        item = {'type': safe_type, 'loc': location, 'msg': message}
        context = {key: value for key, value in error.get('ctx', {}).items()
                   if key in NUMERIC_CONTEXT and type(value) in (int, float)
                   and abs(value) <= 524288 and math.isfinite(value)}
        if context:
            item['ctx'] = context
        result.append(item)
    return result


def apply_response_headers(raw_headers, request_id):
    headers = MutableHeaders(raw=raw_headers)
    for name, value in (('X-Content-Type-Options', 'nosniff'), ('Cache-Control', 'no-store'),
                        ('Referrer-Policy', 'no-referrer'), ('X-Request-ID', request_id)):
        headers[name] = value


class LogBudget:
    def __init__(self, clock=monotonic):
        self.clock = clock
        self.lock = Lock()
        self.windows = {}

    def admit(self, level):
        category = 'ERROR' if level >= logging.ERROR else 'WARNING' if level >= logging.WARNING else 'INFO'
        maximum = {'INFO': 60, 'WARNING': 20, 'ERROR': 10}[category]
        with self.lock:
            now = self.clock()
            start, count, suppressed = self.windows.get(category, (now, 0, 0))
            if now - start >= 60:
                start, count = now, 0
            if count >= maximum:
                self.windows[category] = (start, count, min(suppressed + 1, 2147483647))
                return None
            self.windows[category] = (start, count + 1, 0)
            return suppressed


LOG_BUDGET = LogBudget()


class SafeLogFilter(logging.Filter):
    def filter(self, record):
        if record.name == 'uvicorn.access' or record.levelno < logging.INFO:
            return False
        suppressed = LOG_BUDGET.admit(record.levelno)
        if suppressed is None:
            return False
        record.suppressed_count = suppressed
        return True


class SafeJsonFormatter(logging.Formatter):
    def format(self, record):
        output = {'timestamp': datetime.fromtimestamp(record.created, timezone.utc).isoformat(),
                  'level': 'ERROR' if record.levelno >= 40 else 'WARNING' if record.levelno >= 30 else 'INFO',
                  'event': 'server_error' if record.levelno >= 40 else 'server_event',
                  'suppressed_count': getattr(record, 'suppressed_count', 0)}
        data = getattr(record, 'safe_data', {}) if record.name == 'cloud_security' else {}
        if isinstance(data, dict):
            for key in ('request_id', 'method', 'route', 'status', 'duration_ms', 'outcome', 'error_type', 'location'):
                value = data.get(key)
                if key == 'request_id' and isinstance(value, str) and re.fullmatch('[0-9a-f]{32}', value):
                    output[key] = value
                elif key == 'method' and value in METHODS | {'OTHER'}:
                    output[key] = value
                elif key == 'route' and value in ROUTES | {'/api/scenarios/{scenario_id}', '[unmatched]'}:
                    output[key] = value
                elif key == 'status' and (value is None or type(value) is int and 100 <= value <= 599):
                    output[key] = value
                elif key == 'duration_ms' and type(value) in (int, float) and math.isfinite(value):
                    output[key] = max(0, min(value, 86400000))
                elif key == 'outcome' and value in ('completed', 'failed', 'cancelled', 'disconnected'):
                    output[key] = value
                elif key == 'error_type' and isinstance(value, str) and re.fullmatch('[A-Za-z_][A-Za-z_0-9]{0,79}', value):
                    output[key] = value
                elif key == 'location' and isinstance(value, str) and value.split(':')[0] in PROJECT_FILES and re.fullmatch(r'[a-z_]+\.py:[0-9]{1,7}', value):
                    output[key] = value
            if 'request_id' in output:
                output['event'] = 'http_request'
        return json.dumps(output, ensure_ascii=True, allow_nan=False)


class SafeStreamHandler(logging.StreamHandler):
    def handle(self, record):
        try:
            return super().handle(record)
        except Exception:
            # Logging must never alter HTTP behavior or recursively log its failure.
            return False

    def handleError(self, record):
        pass


def safe_log(data, level):
    try:
        logging.getLogger('cloud_security').log(level, 'http_request', extra={'safe_data': data})
    except Exception:
        pass


def request_metadata(scope):
    path = scope.get('path', '').rstrip('/')
    route = path if path in ROUTES else '/api/scenarios/{scenario_id}' if path.startswith('/api/scenarios/') else '[unmatched]'
    data = {'request_id': uuid4().hex, 'method': scope.get('method') if scope.get('method') in METHODS else 'OTHER',
            'route': route, 'status': None, 'outcome': 'disconnected'}
    scope.setdefault('state', {})['api_safety'] = data
    return data


class RequestSafetyMiddleware:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope['type'] != 'http':
            return await self.app(scope, receive, send)
        data = request_metadata(scope)
        started = monotonic()

        async def wrapped_send(message):
            if message['type'] == 'http.response.start':
                data['status'] = message['status']
                data['response_started'] = True
                apply_response_headers(message['headers'], data['request_id'])
            await send(message)
            if message['type'] == 'http.response.body' and not message.get('more_body', False):
                data['outcome'] = 'completed'

        try:
            await self.app(scope, receive, wrapped_send)
        except BaseException as error:
            data['outcome'] = 'failed' if isinstance(error, Exception) else 'cancelled'
            if isinstance(error, Exception):
                data['error_type'] = type(error).__name__
                trace = error.__traceback__
                while trace:
                    path = Path(trace.tb_frame.f_code.co_filename)
                    if path.parent == ROOT and path.name in PROJECT_FILES:
                        data['location'] = f'{path.name}:{trace.tb_lineno}'
                    trace = trace.tb_next
                if not data.get('response_started'):
                    data['status'] = 500
            raise
        finally:
            data['duration_ms'] = round((monotonic() - started) * 1000, 3)
            if not (scope['path'] == '/api/health' and scope['method'] == 'GET' and data['status'] == 200 and data['outcome'] == 'completed'):
                level = logging.ERROR if data['outcome'] == 'failed' or (data['status'] or 0) >= 500 and data['status'] != 503 else logging.WARNING if (data['status'] or 0) >= 400 else logging.INFO
                safe_log(data, level)
