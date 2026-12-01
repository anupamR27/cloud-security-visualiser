from collections.abc import AsyncIterator
from ipaddress import IPv4Address, IPv6Address
import os
import re
from threading import Lock
from urllib.parse import urlsplit

import networkx as nx
from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.exceptions import RequestValidationError
from starlette.datastructures import Headers
from starlette.middleware.cors import CORSMiddleware
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from attack_paths import find_sensitive_attack_path
from graph_builder import build_graph
from models import Finding, ScanRequest, Scenario
from pdf_report import generate_security_report
from rate_limiting import RateLimiter, RateLimitMiddleware
from remediation import remediate_scenario
from risk_explanations import explain_residual_risks
from scenarios import SCENARIO_FILES, load_scenario
from api_safety import (
    RequestSafetyMiddleware, apply_response_headers, diagnostic, request_metadata,
    sanitize_validation_errors,
)
from security_rules import (
    find_public_database_exposures,
    find_public_ssh_exposures,
)


MAX_REQUEST_BODY_BYTES = 512 * 1024


class RequestSizeLimitMiddleware:
    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        rejection = JSONResponse(
            {"detail": "Request body exceeds the maximum size of 524288 bytes."},
            status_code=413,
        )
        limit = str(MAX_REQUEST_BODY_BYTES).encode("ascii")
        for name, value in scope.get("headers", []):
            if name.lower() == b"content-length":
                value = value.strip(b" \t")
                if value.isdigit():
                    # Compare decimal digits without converting an unbounded integer.
                    value = value.lstrip(b"0")
                    if (len(value), value) > (len(limit), limit):
                        await rejection(scope, receive, send)
                        return

        # Validate the whole bounded body before even bodyless endpoints can run.
        body = bytearray()
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            chunk = message.get("body", b"")
            if len(body) + len(chunk) > MAX_REQUEST_BODY_BYTES:
                await rejection(scope, receive, send)
                return
            body.extend(chunk)
            if not message.get("more_body", False):
                break

        body_sent = False

        async def replay_receive() -> Message:
            nonlocal body_sent
            if not body_sent:
                body_sent = True
                message = {
                    "type": "http.request",
                    "body": bytes(body),
                    "more_body": False,
                }
                body.clear()
                return message
            return await receive()

        await self.app(scope, replay_receive, send)


def parse_cors_origins(raw: str) -> list[str]:
    if not raw.strip(" "):
        return []
    origins = []
    for entry in raw.split(","):
        value = entry.strip(" ")
        try:
            if not value.isascii() or re.search(r"[\x00-\x20\x7f\\%*?#]", value):
                raise ValueError
            parsed = urlsplit(value)
            host = parsed.hostname
            port = parsed.port
            if (
                parsed.scheme != "https" or not host or parsed.path
                or parsed.username is not None or parsed.password is not None
                or parsed.netloc.endswith(":") or port == 0
            ):
                raise ValueError
            if ":" in host:
                host = f"[{IPv6Address(host).compressed}]"
            elif host.split(".")[-1].isdigit():
                host = str(IPv4Address(host))
            elif len(host) > 253 or not all(
                re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                for label in host.split(".")
            ):
                raise ValueError
            origin = f"https://{host}" + (f":{port}" if port not in (None, 443) else "")
        except ValueError as error:
            raise ValueError(
                "CORS_ALLOWED_ORIGINS must contain comma-separated HTTPS origins "
                "without credentials, paths, queries, fragments, or wildcards."
            ) from error
        if origin not in origins:
            origins.append(origin)
    return origins


class ProtectedCORSMiddleware(CORSMiddleware):
    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await super().__call__(scope, receive, send)
            return
        headers = Headers(scope=scope)
        if (
            scope["method"] != "OPTIONS" or "origin" not in headers
            or "access-control-request-method" not in headers
        ):
            await super().__call__(scope, receive, send)
            return

        response = self.preflight_response(request_headers=headers)

        async def send_preflight(message: Message) -> None:
            # Starlette already supplied CORS headers on its 200/400 response.
            # Only early gate rejections need the normal CORS header handling.
            if message["type"] == "http.response.start" and message["status"] in (413, 429):
                await self.send(message, send=send, request_headers=headers)
            else:
                await send(message)

        guarded_response = RateLimitMiddleware(
            RequestSizeLimitMiddleware(response), count_endpoint=False
        )
        await guarded_response(scope, receive, send_preflight)


app = FastAPI(debug=False)
app.state.rate_limiter = RateLimiter()
# Safe default behind an unverified proxy. Enable only for a verified peer source.
app.state.trust_client_address = False
app.add_middleware(RequestSizeLimitMiddleware)
app.add_middleware(RateLimitMiddleware)
app.add_middleware(
    ProtectedCORSMiddleware,
    allow_origins=parse_cors_origins(os.getenv("CORS_ALLOWED_ORIGINS", "")),
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
    allow_credentials=False,
    expose_headers=["Retry-After", "X-Request-ID"],
    max_age=600,
)

app.add_middleware(RequestSafetyMiddleware)


@app.exception_handler(RequestValidationError)
async def validation_error_response(request: Request, error: RequestValidationError) -> JSONResponse:
    return JSONResponse({"detail": sanitize_validation_errors(error.errors())}, status_code=422)


@app.exception_handler(Exception)
async def internal_error_response(request: Request, error: Exception) -> JSONResponse:
    response = JSONResponse({"detail": "An internal server error occurred."}, status_code=500)
    data = request.scope.get("state", {}).get("api_safety")
    if data is None:
        data = request_metadata(request.scope)
    apply_response_headers(response.raw_headers, data["request_id"])
    # This response is created outside user middleware. Reuse the active
    # Starlette header decorator only; never execute its request pipeline.
    options = next(item.kwargs for item in request.app.user_middleware
                   if item.cls is ProtectedCORSMiddleware)
    cors = CORSMiddleware(request.app, **options)

    async def capture_headers(message: Message) -> None:
        response.raw_headers = message["headers"]

    await cors.send({"type": "http.response.start", "status": 500,
                     "headers": response.raw_headers},
                    send=capture_headers, request_headers=request.headers)
    return response


pdf_guard = Lock()


class ReportReservation:
    def __init__(self, guard) -> None:
        self.guard = guard
        self.lock = Lock()
        self.state = "pending"

    def start(self) -> bool:
        with self.lock:
            if self.state != "pending":
                return False
            self.state = "running"
            return True

    def close(self, expected_state: str) -> None:
        with self.lock:
            if self.state == expected_state:
                self.state = "closed"
                self.guard.release()


async def admit_pdf() -> AsyncIterator[ReportReservation]:
    if not pdf_guard.acquire(blocking=False):
        raise HTTPException(
            status_code=503,
            detail="A security report is already being generated. Please retry later.",
            headers={"Retry-After": "30"},
        )
    reservation = ReportReservation(pdf_guard)
    try:
        yield reservation
    finally:
        reservation.close("pending")


def serialize_graph(
    graph: nx.DiGraph,
) -> dict[str, list[dict[str, object]]]:
    return {
        "nodes": [
            {"id": node_id, **attributes}
            for node_id, attributes in graph.nodes(data=True)
        ],
        "edges": [
            {"source": source, "target": target, **attributes}
            for source, target, attributes in graph.edges(data=True)
        ],
    }


@app.get("/api/health")
def get_health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/api/scenarios/{scenario_id}")
def get_scenario_graph(
    scenario_id: str,
) -> dict[str, list[dict[str, object]]]:
    if scenario_id not in SCENARIO_FILES:
        raise HTTPException(status_code=404, detail=f"Unknown scenario: {diagnostic(scenario_id)}")
    scenario = load_scenario(scenario_id)

    graph = build_graph(scenario)

    return serialize_graph(graph)


@app.post("/api/validate")
def validate_scenario(scenario: Scenario) -> dict[str, object]:
    graph = build_graph(scenario)
    return {
        **serialize_graph(graph),
        "summary": {
            "total_resources": graph.number_of_nodes(),
            "total_edges": graph.number_of_edges(),
        },
    }


def analyze_scenario(scenario: Scenario) -> dict[str, object]:
    events: list[dict[str, object]] = [{"type": "scan_started"}]
    graph = build_graph(scenario)
    findings: list[Finding] = []

    for rule in (find_public_ssh_exposures, find_public_database_exposures):
        rule_findings = rule(graph)
        findings.extend(rule_findings)
        events.extend(
            {
                "type": "finding_detected",
                "resource": finding.resource,
                "severity": finding.severity,
            }
            for finding in rule_findings
        )

    path = find_sensitive_attack_path(graph, events)
    attack_paths = []
    if path is not None:
        attack_paths.append(path)
        path_finding = Finding(
            resource=path[-1],
            severity="critical",
            explanation=(
                "A network path from the Internet reaches a private sensitive "
                "resource through a compute resource."
            ),
            remediation=(
                "Restrict network access along the path to only required sources."
            ),
        )
        findings.append(path_finding)
        events.append(
            {
                "type": "finding_detected",
                "resource": path_finding.resource,
                "severity": path_finding.severity,
            }
        )

    events.append({"type": "scan_completed"})

    return {
        "summary": {
            "total_resources": graph.number_of_nodes(),
            "total_findings": len(findings),
            "high": sum(finding.severity == "high" for finding in findings),
            "critical": sum(
                finding.severity == "critical" for finding in findings
            ),
            "attack_paths": len(attack_paths),
        },
        "findings": findings,
        "attack_paths": attack_paths,
        "events": events,
    }


@app.post("/api/scan")
def scan_scenario(request: ScanRequest) -> dict[str, object]:
    if request.scenario_id not in SCENARIO_FILES:
        raise HTTPException(status_code=404, detail=f"Unknown scenario: {diagnostic(request.scenario_id)}")
    scenario = load_scenario(request.scenario_id)

    return analyze_scenario(scenario)


@app.post("/api/scan-custom")
def scan_custom_scenario(scenario: Scenario) -> dict[str, object]:
    result = analyze_scenario(scenario)
    return {
        **result,
        "security_status": (
            "vulnerable" if result["findings"] else "no_detected_risks"
        ),
    }


@app.post("/api/remediate")
def remediate_configuration(scenario: Scenario) -> dict[str, object]:
    return build_remediation_result(scenario)


def build_remediation_result(scenario: Scenario) -> dict[str, object]:
    original_scan = analyze_scenario(scenario)
    proposed_configuration, changes = remediate_scenario(scenario)
    verification_scan = analyze_scenario(proposed_configuration)
    explanations = explain_residual_risks(
        proposed_configuration,
        verification_scan["findings"],
        verification_scan["attack_paths"],
    )

    return {
        "original_scan": original_scan,
        "proposed_configuration": proposed_configuration,
        "changes": changes,
        "verification_scan": verification_scan,
        "before_after": {
            "initial_findings": original_scan["summary"]["total_findings"],
            "remaining_findings": verification_scan["summary"][
                "total_findings"
            ],
        },
        "remaining_findings": verification_scan["findings"],
        "remaining_attack_paths": verification_scan["attack_paths"],
        "residual_explanations": explanations["residual_explanations"],
        "remaining_path_explanations": explanations[
            "remaining_path_explanations"
        ],
        "security_status": (
            "residual_risks"
            if verification_scan["findings"]
            else "no_detected_risks"
        ),
    }


@app.post("/api/report")
def create_security_report(
    scenario: Scenario, reservation: ReportReservation = Depends(admit_pdf)
) -> Response:
    if not reservation.start():
        raise HTTPException(
            status_code=503,
            detail="A security report is already being generated. Please retry later.",
            headers={"Retry-After": "30"},
        )
    try:
        remediation_result = build_remediation_result(scenario)
        report = generate_security_report(scenario, remediation_result)
        return Response(
            content=report,
            media_type="application/pdf",
            headers={
                "Content-Disposition": (
                    'attachment; filename="cloud-security-assessment.pdf"'
                )
            },
        )
    finally:
        reservation.close("running")
