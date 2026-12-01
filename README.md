# Cloud Security Visualiser

Cloud Security Visualiser is a teaching and demonstration application for analyzing simplified cloud infrastructure models. Users can select a predefined scenario or upload Scenario JSON, inspect the directed resource graph, run deterministic security checks, animate a potential attack path, generate a one-pass remediation proposal, verify that proposal, and download the proposed JSON or a PDF assessment.

The application analyzes only the submitted model. It does not connect to a cloud account or change deployed infrastructure.

## Features

- Predefined **Secure** and **Vulnerable** scenarios.
- Pydantic validation and graph preview for custom Scenario JSON.
- Interactive Cytoscape.js graph with node details and parallel connections.
- Deterministic checks for supported public SSH and database exposures.
- NetworkX breadth-first search (BFS) for one potential Internet-to-sensitive-resource path.
- Animated scan events and attack-path playback.
- One-pass proposals that remove only supported risky connections from a copy.
- Verification scan of the proposed configuration.
- Evidence-based explanations for residual findings and remaining paths.
- Proposed Scenario JSON download for review or re-upload.
- Stateless PDF security assessment generation.

## Tech stack

| Layer | Technologies |
| --- | --- |
| Backend | Python 3.11, FastAPI, Pydantic, NetworkX |
| Reporting | ReportLab |
| Frontend | React, TypeScript, Vite |
| Graph UI | Cytoscape.js |
| Tests | Python `unittest`, FastAPI `TestClient` |

## Architecture overview

```text
Scenario JSON
    -> Pydantic validation
    -> NetworkX MultiDiGraph
    -> deterministic rules + multi-source BFS
    -> findings, potential path, and scan events
    -> React and Cytoscape.js presentation

Validated Scenario
    -> one-pass remediation on a copy
    -> verification analysis
    -> residual-risk explanations
    -> proposed JSON and PDF outputs
```

The React frontend calls the FastAPI endpoints through Vite's local `/api` proxy. The backend validates every custom Scenario before building a directed multigraph, allowing multiple connections between the same two resources. Remediation and reporting reuse the same analysis pipeline so their before/after results follow the same rule and path semantics.

See [Architecture](docs/ARCHITECTURE.md) for module responsibilities and request lifecycles, and [Demo guide](docs/DEMO.md) for a 5–7 minute walkthrough.

## Installation and local development

The commands below target macOS or Linux. Run them from a project checkout.

The tested runtimes are Python **3.11.9** (`.python-version`), Node.js
**24.22.2** (`.nvmrc`), and npm **11.19.1** (bundled with that Node installation).
Use Python 3.11 and Node 24 for this project. Python version managers such as
pyenv can read `.python-version`; otherwise select Python 3.11.9 explicitly.
The file does not change a system Python installation.

`requirements.txt` pins the six direct backend dependencies and automatically
loads `constraints.txt`, which pins the 21 transitive dependencies required by
the tested environment, including `uvicorn[standard]`. Constraints limit versions
without forcing optional or platform-specific packages to be installed. They
exclude pip and setuptools, which are environment tooling. This prevents version
drift in the tested dependency graph without adding a dependency manager. It is
not a hash-verified, cross-platform lockfile; other operating systems still need
clean-install verification. Pinning does not establish that a package is secure.

For the frontend, keep `package.json` and `package-lock.json` together and use
`npm ci` to install the locked dependency tree. Select Node with `nvm use` from
the repository root before running npm commands; this avoids accidentally using
an older system or Homebrew Node executable. No global shell changes are needed.

### 1. Install backend dependencies

```bash
cd /path/to/Cloud_Security
python3.11 --version  # Expected baseline: Python 3.11.9
python3.11 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

### 2. Install frontend dependencies with Node 24

Install [NVM](https://github.com/nvm-sh/nvm) first if it is not already available.

```bash
cd /path/to/Cloud_Security
source "$NVM_DIR/nvm.sh"
nvm install
nvm use
node --version  # v24.22.2
npm --version   # 11.19.1
npm --prefix frontend ci
```

### 3. Start FastAPI

In the first terminal:

```bash
cd /path/to/Cloud_Security
source .venv/bin/activate
python -m uvicorn main:app --host 127.0.0.1 --port 8000 --workers 1 --no-proxy-headers --no-access-log --no-server-header --log-config logging_config.json
```

The health endpoint is available at `http://127.0.0.1:8000/api/health`.

### Abuse protection and PDF admission

Use exactly **one Uvicorn worker**. The limiter and PDF guard share state only
within one process; additional workers would each have independent allowances.

| Endpoint | Requests per client in a rolling 60-second window |
| --- | ---: |
| `/api/scan` | 30 |
| `/api/validate` | 10 |
| `/api/scan-custom` | 10 |
| `/api/remediate` | 5 |
| `/api/report` | 2, with at least 30 seconds between admissions |

There is also a **120-request rolling-minute service-wide cap across all clients**
and a separate **30-request rolling-minute aggregate cap for unknown clients**.
Unknown clients share the endpoint allowances as well. Only `GET /api/health` is
exempt from rate accounting; its request body still passes the 512 KiB check.
Other paths use the global fallback. Endpoint buckets also cover other HTTP
methods and trailing-slash variants. All recognized CORS preflights count toward
the service and applicable unknown-client caps, but do not consume endpoint
quotas or report spacing. This applies even when CORS rejects the preflight.
OPTIONS without both Origin and Access-Control-Request-Method retains ordinary
endpoint accounting. Preflights never acquire the PDF guard or execute endpoints.

The limiter checks service-wide capacity first, then the unknown aggregate gate
when applicable, then the endpoint gate. Passing a gate consumes its allowance,
even if a later gate or endpoint rejects the request. There are no refunds for
413, 422, 404, 500, or PDF-busy 503 responses. Rejection at a gate does not extend
that gate's window. Windows expire timestamps at exactly 60 seconds.

Rate rejection returns HTTP **429**, JSON
`{"detail":"Too many requests. Please retry later."}`, and an integer
`Retry-After` in seconds, rounded up from the blocking gate's next eligible time.
It runs before body collection: an already rate-limited oversized request gets
429; otherwise the existing size middleware returns 413. The frontend displays
validated Retry-After delays as advisory information without automatic retries.

Only one report-generation pipeline (including remediation and verification)
can run per process. Competing requests receive HTTP **503**, `Retry-After: 30`,
and JSON `{"detail":"A security report is already being generated. Please retry later."}`.
The guard has no waiting queue. Its request-local reservation starts pending,
becomes running when the synchronous endpoint claims it, and closes when that
worker finishes. Request cancellation releases only pending reservations; a
running worker releases its own guard in `finally`, including on failure. A
cancelled request cannot release a newer request's guard. Retry hints do not
guarantee capacity will be available when the client retries.

**Client identity and pending Phase 9 verification:** the application ignores raw
forwarding headers and defaults `app.state.trust_client_address` to `False`, so
all requests use the shared unknown identity until the operator explicitly
trusts the ASGI address source. With that flag enabled before serving, it accepts
validated IPv4/IPv6 transport-peer addresses and normalizes IPv4-mapped IPv6.
Missing, invalid, and scoped addresses remain unknown. A valid transport-peer IP
is not proof of an end user's identity. Shared NAT/proxy addresses share quotas.

For a direct local connection only, the explicit opt-in startup command is:

```bash
python -c 'import main, uvicorn; main.app.state.trust_client_address = True; uvicorn.run(main.app, host="127.0.0.1", port=8000, workers=1, proxy_headers=False, access_log=False, server_header=False, log_config="logging_config.json")'
```

Do not enable proxy-header trust for arbitrary senders or use
`--forwarded-allow-ips="*"` without a verified trust model. During authorized
Phase 9 deployment, establish the actual Render transport peer and proxy chain,
verify whether direct backend access is possible, and determine how the edge
handles supplied forwarding headers. Test two known client networks and forged
headers, configure only the verified trust boundary, and repeat the tests.
**Render client-IP trust is not verified.** Keep unknown-client mode if that
verification cannot establish a trustworthy end-user address.

Storage is bounded to 1,024 identified clients, five fixed endpoint buckets per
client, and separate bounded global/unknown state. Inactive client records expire
after their last admitted timestamp ages out. New identities receive 429 when
the table is full; active records are not evicted to provide fresh quotas.

These in-memory protections reset on restarts and Render cold starts. They are
an intentional ₹0 compromise, not a distributed limiter or complete DDoS defense.
The 120/minute cap is an initial policy, **not a measured Render capacity guarantee**.
One abusive client can exhaust shared service capacity. These controls do not
fully address slow uploads, network exhaustion, or aggregate memory/CPU pressure.

### 4. Start Vite

In a second terminal:

```bash
cd /path/to/Cloud_Security
source "$NVM_DIR/nvm.sh"
nvm use
npm --prefix frontend run dev
```

Open `http://localhost:5173`. Vite proxies `/api` requests to FastAPI at `http://127.0.0.1:8000`.

### Frontend/backend API boundary

For normal local development, leave `VITE_API_BASE_URL` unset. The existing Vite
proxy handles relative `/api` requests; browser CORS permission is unnecessary.

Production builds **require `VITE_API_BASE_URL`**, set to the approved Render
HTTPS origin before building. Use only an origin: no `/api`, other paths,
credentials, query, or fragment. Trailing root slashes are normalized. Missing
or unsafe production configuration fails the build. The shared request helper
also validates the configuration before sending requests and uses
`credentials: "omit"`. Vite embeds this public value at build time; changing it
requires rebuilding. Never put secrets in `VITE_*` variables.

On the backend, set `CORS_ALLOWED_ORIGINS` to a comma-separated list containing
the exact approved Vercel origin and any explicitly approved preview origins.
Origins must use HTTPS and have no paths (including a trailing slash), credentials,
queries, fragments, or wildcards. Invalid configuration stops application startup.
Hostnames are normalized to lowercase and default HTTPS port 443 is omitted;
other ports must match exactly. Missing or empty configuration allows no
cross-origin browser access. There are no automatic localhost or preview defaults.
No actual deployment addresses are supplied here, and no `.env` files are needed.

CORS permits GET and POST, Content-Type plus Starlette's standard safelisted
headers, and no credentials. Retry-After and X-Request-ID are explicitly exposed; the frontend
already reads the safelisted Content-Type and chooses its own PDF filename.
Preflight permissions may be cached for 600 seconds, subject to browser behavior.
CORS is a browser access policy, not authentication or a defense against direct
API requests. Client-IP trust remains independent of Origin headers.

For ordinary requests, request metadata/header handling surrounds CORS response
handling, rate limiting, the
existing 524,288-byte body limit, then FastAPI validation and endpoint execution.
The CORS adapter prepares Starlette's preflight response, but applies rate and
body checks exactly once before returning it. Rejection precedence is 429, then
413, then Starlette's prepared 200/400 response. Approved origins receive CORS
headers on actual 413, 422, 429, and 503 responses. Unapproved origins receive
no Access-Control-Allow-Origin permission. Preflights have the same streamed
body limit, including missing or inaccurate Content-Length headers.

The frontend shows curated errors for oversized/invalid input, rate limits,
temporary unavailability, server failures, and unexpected response formats.
Validation messages show at most five issues of at most 300 characters each,
without displaying echoed input objects or raw provider responses. Retry-After
accepts safe non-negative integer seconds or valid HTTP-date values. The delay
is advisory, not a guarantee that capacity will be available.

Requests have a 90-second deadline covering both fetching and reading the body.
Pending messages explain possible startup delay. Retry loading retries a failed
bundled graph request; other actions use their existing buttons (or choosing the
upload again). There are zero automatic retries, keep-alive pings, or polling loops.
Changing input cancels stale browser requests. Cancelling or timing out does not
prove backend computation stopped; the cancellation-safe PDF guard remains held
until an active worker finishes.

The browser rejects selected JSON files larger than 524,288 bytes before reading
or parsing them. Files exactly at the boundary proceed to parsing and validation.
This is a usability check: file bytes and serialized HTTP request bytes may differ,
and heavily formatted files may need compacting. Backend size and model validation
remain authoritative.

A custom workflow uses four POSTs (validate, scan, remediate, report), with up to
four initial preflights when calling across origins. Verification within remediation
does not make another HTTP request. Animation and proposed-JSON downloads are local.
Unknown clients still share allowances; multiple users may reach shared caps.

Rejected preflights can appear as network failures to browser JavaScript.
Provider-generated responses may lack application CORS headers. Application-generated
unexpected 500 responses now receive the active Starlette CORS policy and generic JSON. A network failure is not
proof of a cold start. Actual Render/Vercel HTTPS communication and Render client-IP
trust remain unverified until authorized deployment (client-IP verification: Phase 9).

### Production-safe errors, headers, and logging

Use the full Uvicorn command above, including `--log-config logging_config.json`,
`--no-access-log`, and `--no-server-header`. These settings are required for safe
server logging; importing the application alone does not configure Uvicorn.
Application logging is quiet until configured. No log files, external collectors,
new dependencies, or monitoring services are used. The JSON stream goes to stderr.
Render can capture this stream in its existing dashboard; actual provider behavior
and retention must still be checked during authorized deployment.

Unexpected application failures return HTTP 500 and
`{"detail":"An internal server error occurred."}`. Exceptions still propagate to
the server after response handling; the configured formatter never renders their
messages, arguments, traceback text, source lines, or locals. Known bundled-file
loading failures are internal errors; genuinely unknown scenario identifiers stay
404. Unknown identifier diagnostics are bounded and control characters escaped.
Validation stays HTTP 422 with `detail` containing error types, bounded useful
locations/messages, and allowlisted finite numeric constraints such as
`ctx.max_length`. Submitted `input`, exception context, and documentation URLs are
removed. Unknown error messages/types receive generic replacements. Short identifier
field names and bounded graph identifiers remain intentional client diagnostics;
this does not promise to conceal every user-chosen identifier from its submitter.
They are never included in application logs.

Every application HTTP response, including health checks, PDFs, preflights and
errors, receives `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`,
`Referrer-Policy: no-referrer`, and a generated `X-Request-ID`. Supplied request IDs
are ignored. Each preflight and subsequent request has its own ID. Approved origins
can read the ID and Retry-After through CORS. Existing PDF Content-Disposition,
Content-Type, Retry-After, CORS permission headers and max-age are preserved.
No HSTS, CSP, framing policy, or other Phase 6 frontend policy is added. No-store
instructs HTTP caches; it does not erase downloaded PDFs or prevent deliberate
application storage. Browser preflight-cache behavior still needs manual acceptance.

Application JSON log fields are UTC timestamp, level, fixed event, request ID,
normalized method, fixed route/template, status, monotonic duration in milliseconds,
outcome, and suppressed count. Unexpected errors may include a bounded exception
class and a project filename/line number, never an absolute path. Server records
use generic server-event/server-error labels and never interpolate raw arguments.
Request/response bodies, query strings, cookies, credentials, client IPs, uploaded
infrastructure and reports are not logged. Successful exact health checks are quiet.
Client errors and busy reports use WARNING; unexpected failures use ERROR.

One shared process-local budget permits at most 60 INFO, 20 WARNING and 10 ERROR
records per fixed 60-second logging window. These are not API quotas. Counters are
lock-protected, use monotonic time, and saturate at 2,147,483,647 suppressed records.
The next admitted record in that category reports accumulated suppression. There
is no timer/job to flush idle summaries. ERROR capacity is separate from lower
levels. Application, root and Uvicorn records share the configured handler/filter;
logger propagation is disabled on named loggers. Access records are explicitly
filtered even if emitted directly, avoiding Python's last-resort handler fallback.
Formatting, filtering and stream-output errors are dropped without recursive logging
and cannot change API results or mask the original request exception.

Logging budgets reset with process restarts. Some request IDs will have no retained
log record because of suppression, output failure, or provider retention. Request
duration measures the ASGI request lifetime; cancellation does not imply a worker
stopped. The PDF worker continues to own its reservation until completion. Failures
after response headers were sent cannot become a replacement 500; they propagate
without sending a second response-start. Production-safe logging trades full
tracebacks and verbose startup messages for minimal records; debug with synthetic
local reproductions. Do not enable telemetry exporters or alternate raw log handlers
without reviewing their data collection separately.

Phase 4 browser acceptance remains outstanding. Verify readable cross-origin 500
responses and X-Request-ID, PDF downloads, preflight caching, and the real log stream
manually. Provider-generated errors, HTTPS/HSTS ownership and Render client-IP trust
remain production verification tasks (client-IP trust: Phase 9).

### Frontend Content Security Policy (Phase 6)

Production builds generate `frontend/dist/security-headers.json` using the same
normalized `VITE_API_BASE_URL` compiled into the frontend. There is no wildcard,
all-HTTPS, Render-subdomain, same-origin API fallback, or development allowance in
production connect-src. Missing or invalid production API configuration still fails.

The approved policy is below. `<VALIDATED_API_ORIGIN>` describes the build value;
it is never emitted literally and is not a deployment hostname:

```text
default-src 'none'; script-src 'self'; script-src-attr 'none';
style-src 'self' 'sha256-pgvDUBa4IjFA2yuSJ2cqcyxmNYJMborsd0ORcRv9vw8=';
style-src-attr 'none'; connect-src <VALIDATED_API_ORIGIN>;
img-src 'none'; font-src 'none'; object-src 'none'; base-uri 'none';
frame-ancestors 'none'; form-action 'none'; worker-src 'none'; frame-src 'none'
```

Same-origin bundled modules and CSS are allowed. Cytoscape 3.34.4 injects exactly
`.__________cytoscape_container { position: relative; }`; only that stylesheet's
approved SHA-256 hash is allowed. Tests independently extract its exact text from
the installed dependency and inspect the production bundle. A changed dependency
stylesheet requires review, not automatic authorization of a new hash. Canvas size
and position changes use direct style properties; no unsafe-inline exception is
added. There are no required downloaded images/fonts, frames, workers or native
form submissions. JSON/PDF Blob URLs are download links, not script/image/worker
sources. No blob: permission, unsafe-eval, or broad source allowance is introduced.

Preview adds these five headers: Content-Security-Policy, X-Content-Type-Options:
nosniff, X-Frame-Options: DENY, Referrer-Policy: no-referrer, and Permissions-Policy:
camera=(), microphone=(), geolocation=(). HTML, SPA fallback pages and unversioned
metadata use Cache-Control: no-cache. Known content-hashed JS/CSS assets use
public, max-age=31536000, immutable. Backend no-store is not applied globally to
frontend assets. No HSTS, COOP, COEP or CORP policy is added here.

The generated manifest contains version 1, apiOrigin, the exact headers map,
SHA-256 digests of built files (including index.html), and a buildId checksum
binding the origin to the sorted file digests. Preview validates the exact policy,
canonical origin, allowed file paths, file contents, and checksum before starting.
Missing, malformed, weakened or stale manifests fail clearly. Changing current
environment variables does not change an existing preview's policy; rebuild to
change the backend origin. Assets must be treated as immutable while preview is
running; restart preview after a rebuild. These checks detect inconsistent build
artifacts, not malicious replacement of the complete build. The manifest is public
metadata, not a signed security boundary or independently enforced hosting policy.

Normal `npm --prefix frontend run dev` and its existing /api proxy/HMR remain
unchanged. Use production preview to inspect the enforced document policy:

```bash
source "$NVM_DIR/nvm.sh"
nvm use
node --test frontend/tests/security-policy.test.mjs
VITE_API_BASE_URL=https://backend.example.test npm --prefix frontend run build
npm --prefix frontend run preview -- --host 127.0.0.1 --port 4173 --strictPort
```

The example backend origin is non-live and only for build verification. Do not
send requests to it. For local header inspection use curl against the preview:

```bash
curl -I http://127.0.0.1:4173/
curl -I http://127.0.0.1:4173/nested/fallback
curl -I http://127.0.0.1:4173/security-headers.json
```

Also inspect a JS/CSS asset path listed in the manifest for immutable caching.
These requests do not execute the frontend or contact the backend. In a browser,
disable JavaScript for the first header inspection, or block the exact non-live
backend origin in DevTools before loading the page with JavaScript enabled. An API
failure is expected with this build; it cannot demonstrate functional scanning.
Do not relax HTTPS or connect-src merely to reach the HTTP development backend.

Manual acceptance has three distinct stages:

1. Ordinary development at port 5173 with the local backend: verify both bundled
   scenarios, custom uploads, graph selection/pan/zoom/resize, animations, scanning,
   remediation/verification, safe errors, and JSON/PDF downloads. This does not
   verify production CSP.
2. Built preview at port 4173: inspect document/asset/metadata headers and fallback
   paths, framing rejection, permission restrictions and browser CSP diagnostics.
   Full workflow verification under CSP requires a reachable approved HTTPS backend
   (or an explicitly controlled HTTPS test backend), not the non-live example.
3. Actual deployment: repeat full workflows and CSP checks against the real HTTPS
   API, verify CORS and request-ID visibility, asset caching, provider error pages,
   and final headers on deployed responses. Retain the outstanding Phase 4/5 checks.

No Vercel configuration is created in Phase 6. During Phase 8, establish the real
backend origin and approved Vercel project root, then transfer the reviewed policy
into literal frontend/vercel.json header rules before deployment configuration is
processed. Static JSON does not substitute VITE_API_BASE_URL automatically. Require
an exact comparison of all five header values with the build manifest before every
deployment, plus the resource-specific cache rules and matching runtime origin.
Do not generate the active vercel.json late in the application build and assume it
will be reread. No account, GitHub integration, deployment or paid feature is needed
for this phase. Hosting HSTS/TLS behavior remains a deployment verification item.

Automated tests exercise the actual Vite preview middleware with real HTTP request
and response objects but substitute the TCP listener. They are not live-server or
browser tests. A successful build does not prove Cytoscape, downloads or other
workflows function under browser-enforced CSP. Browser compatibility remains open
until manual evidence exists; policy changes require explicit review.

### 5. Run checks

Backend unit tests:

```bash
cd /path/to/Cloud_Security
.venv/bin/python -B -m unittest discover -s tests -v
```

Frontend type-check and production build (non-live test origin for build
verification only; do not use this artifact to send application data):

```bash
cd /path/to/Cloud_Security
source "$NVM_DIR/nvm.sh"
nvm use
VITE_API_BASE_URL=https://backend.example.test npm --prefix frontend run build
```

The build script includes `tsc --noEmit` before Vite; it does not run lint checks.
For a usable production artifact, replace the test origin with the approved
backend origin. A build with the variable unset, an HTTP URL, or an `/api` suffix
must fail. The build itself does not contact the configured origin.

Focused CORS and middleware checks:

```bash
.venv/bin/python -B -m unittest discover -s tests -p 'test_api_safety.py' -v
.venv/bin/python -B -m unittest discover -s tests -p 'test_cors_api.py' -v
```

For real-browser CORS verification without weakening HTTPS configuration, stop
the ordinary local backend and run this test-only, loopback-bound harness:

```bash
.venv/bin/python -B - <<'PY'
import sys
import uvicorn
sys.path.insert(0, "tests")
from test_cors_api import cors_test_application
with cors_test_application(["http://127.0.0.1:5173"]) as application:
    uvicorn.run(application, host="127.0.0.1", port=8000, workers=1, proxy_headers=False, access_log=False, server_header=False, log_config="logging_config.json")
PY
```

Run Vite normally without VITE_API_BASE_URL. From the browser console at
`http://127.0.0.1:5173`, a direct fetch to `http://127.0.0.1:8000/api/health`
with `credentials: "omit"` must be readable. Repeat from `http://localhost:5173`:
the different origin must be denied. This test-only allowlist is injected by the
test fixture, never accepted by the production environment parser.

Also check direct cross-origin POST responses for 413/422/429/503 and readable
Retry-After, then exercise the UI through its normal proxy: both bundled graphs,
custom upload, scan and animation, remediation/verification, JSON/PDF downloads,
duplicate clicks, cancellation, timeout, retry, and safe non-JSON error messages.
Use only local fixtures and local servers. Curl and automated ASGI checks alone
do not verify browser CORS enforcement. Browser checks and production deployment
checks must be reported separately from backend tests and build results.

## Custom JSON format

A custom upload must be one complete Scenario object. This minimal example is valid:

```json
{
  "id": "minimal-web",
  "name": "Minimal web scenario",
  "description": "An Internet-facing web service.",
  "nodes": [
    {
      "id": "internet",
      "name": "Internet",
      "type": "internet",
      "public": true,
      "sensitive": false
    },
    {
      "id": "web-server",
      "name": "Web server",
      "type": "compute",
      "public": true,
      "sensitive": false
    }
  ],
  "edges": [
    {
      "source": "internet",
      "target": "web-server",
      "protocol": "TCP",
      "port": 443,
      "reason": "Public HTTPS access"
    }
  ]
}
```

Required fields:

- **Scenario:** `id`, `name`, `description`, `nodes`, `edges`.
- **Node:** `id`, `name`, `type`, `public`, `sensitive`.
- **Edge:** `source`, `target`, `protocol`, `port`, `reason`.

Validation rules:

- Node `type` must be `internet`, `compute`, or `database`.
- A Scenario may contain at most 100 nodes and 500 edges.
- Ports must be integers from 1 through 65535.
- Node IDs must be unique.
- Every edge `source` and `target` must reference an existing node ID.
- Parallel edges are supported: repeated source/target pairs can represent different protocols, ports, or purposes.

The application does not accept arbitrary AWS exports, Terraform, or CloudFormation files.

## API overview

| Method | Endpoint | Request | Purpose |
| --- | --- | --- | --- |
| `GET` | `/api/health` | None | Return `{"status":"ok"}`. |
| `GET` | `/api/scenarios/{scenario_id}` | Path ID: `secure` or `vulnerable` | Return graph nodes and edges for a predefined scenario. |
| `POST` | `/api/scan` | `{"scenario_id":"secure"}` | Analyze a predefined scenario. |
| `POST` | `/api/validate` | Scenario JSON | Validate custom JSON and return graph data plus resource/edge counts. |
| `POST` | `/api/scan-custom` | Scenario JSON | Analyze a custom Scenario and include its supported-risk status. |
| `POST` | `/api/remediate` | Scenario JSON | Return the original analysis, proposed copy, changes, verification, and residual explanations. |
| `POST` | `/api/report` | Scenario JSON | Run the remediation/verification pipeline and return an `application/pdf` attachment. |

Example predefined scan:

```bash
curl -X POST http://127.0.0.1:8000/api/scan \
  -H 'Content-Type: application/json' \
  -d '{"scenario_id":"vulnerable"}'
```

FastAPI returns HTTP 422 when submitted Scenario JSON fails Pydantic validation.

## Supported security checks

| Check | Current condition | Severity |
| --- | --- | --- |
| Public SSH exposure | An `internet` node has a directed TCP connection on port 22 to a `compute` node. Protocol matching is case-insensitive. | High |
| Direct public database exposure | An `internet` node has a directed TCP connection on port 3306 or 5432 to a `database` node. | Critical when the database is sensitive; otherwise high |
| Potential attack path | A directed path starts at any `internet` node, passes through a `compute` node, and reaches a node that is sensitive and not public. | Critical finding on the destination |

The path check uses multi-source BFS and returns at most the first qualifying path. It establishes modeled network reachability, not exploitation or compromise. The project does not implement a comprehensive cloud-security rule catalog.

## Remediation and verification

The remediation engine performs exactly one pass over a validated Scenario copy. It proposes removal only for:

- Internet-to-compute TCP/22 connections.
- Internet-to-database TCP/3306 or TCP/5432 connections.

All other connections are preserved, including Internet-facing HTTPS and application-to-database traffic. The original Scenario is not mutated. One verification scan analyzes the proposed copy, after which the API explains remaining findings and paths with connection evidence and manual mitigation guidance. Residual risk can therefore remain, and no changes are applied to real infrastructure.

## Downloads

- **Proposed JSON:** created in the browser from the remediation response. It can be reviewed, edited, or uploaded again through the same validation workflow.
- **PDF assessment:** generated by ReportLab in memory for each request. It contains the infrastructure overview, initial findings, proposed changes, verification results, remaining risks and paths, evidence, and security limitations.

No report database or persistent report storage is used.

## Limitations

- The input is a simplified JSON model, not a live cloud inventory.
- There is no cloud-account integration and no deployed infrastructure is modified.
- Only three resource types and a small deterministic rule set are supported.
- At most one potential attack path is reported.
- BFS reachability does not prove successful exploitation or compromise.
- Remediation is targeted and one-pass, so residual risks may remain.
- “No detected risks” means only that the current rules found none; it is not a security guarantee.
- Large valid graphs can become visually crowded.
