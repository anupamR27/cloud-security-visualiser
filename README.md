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
python -m uvicorn main:app --host 127.0.0.1 --port 8000 --workers 1 --no-proxy-headers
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
python -c 'import main, uvicorn; main.app.state.trust_client_address = True; uvicorn.run(main.app, host="127.0.0.1", port=8000, workers=1, proxy_headers=False)'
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
headers, and no credentials. Only Retry-After is explicitly exposed; the frontend
already reads the safelisted Content-Type and chooses its own PDF filename.
Preflight permissions may be cached for 600 seconds, subject to browser behavior.
CORS is a browser access policy, not authentication or a defense against direct
API requests. Client-IP trust remains independent of Origin headers.

For ordinary requests, the order is CORS response handling, rate limiting, the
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
Provider-generated responses and unexpected outer 500 responses may lack CORS
headers; outer exception handling remains Phase 5 work. A network failure is not
proof of a cold start. Actual Render/Vercel HTTPS communication and Render client-IP
trust remain unverified until authorized deployment (client-IP verification: Phase 9).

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
    uvicorn.run(application, host="127.0.0.1", port=8000, workers=1, proxy_headers=False)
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
