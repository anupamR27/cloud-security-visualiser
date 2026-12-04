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

The tested runtimes are Python **3.11.18** (`.python-version`), Node.js
**24.23.0** (`.nvmrc`), and npm **11.21.3** (bundled with that Node installation).
Use Python 3.11 and Node 24 for this project. Python version managers such as
pyenv can read `.python-version`; otherwise select Python 3.11.18 explicitly.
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

These installation examples are for a new checkout. On the migrated Phase 7D Mac,
use the explicit commands in [Phase 7D local development](#phase-7d-local-development)
below. They select the private runtimes without changing global defaults; the
original `.venv` is retained only for rollback.

### 1. Install backend dependencies

```bash
cd /path/to/Cloud_Security
python3.11 --version  # Expected: Python 3.11.18
test ! -e .venv
python3.11 -m venv .venv
source .venv/bin/activate
python -m pip install --only-binary=:all: pip==26.3
python -m pip uninstall --yes setuptools
python -m pip install --only-binary=:all: -r requirements.txt
```

### 2. Install frontend dependencies with Node 24

Install [NVM](https://github.com/nvm-sh/nvm) first if it is not already available.

```bash
cd /path/to/Cloud_Security
source "$NVM_DIR/nvm.sh"
nvm install
nvm use
node --version  # v24.23.0
npm --version   # 11.21.3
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

No Vercel configuration was created in Phase 6. Phase 8 adds the configuration
described below; Phase 9D binds the backend origin confirmed by the owner.
Transfer the reviewed policy into literal frontend/vercel.json header rules before
deployment configuration is processed. Static JSON does not substitute
VITE_API_BASE_URL automatically. Require
an exact comparison of all five header values with the build manifest before every
deployment, plus the resource-specific cache rules and matching runtime origin.
Do not generate the active vercel.json late in the application build and assume it
will be reread. No account, GitHub integration, deployment or paid feature is needed
for this phase. Hosting HSTS/TLS behavior remains a deployment verification item.

### Phase 8 deployment configuration — origins bound in Phase 9D

These files prepare a public MVP on Render Free and Vercel Hobby; they do not
create accounts, connect GitHub, provision resources or deploy anything. Phase 9
requires separate approval, including any initial build triggered by creation.
The application, dependency pins and GitHub workflow are unchanged.

#### Budget and provider controls

The absolute budget is **₹0**: no payment methods, trials, paid plans, purchased
domains, add-ons, databases, disks or extra instances. Confirm Hobby eligibility
for personal/non-commercial use and that neither account has a payment method
before provisioning. Stop if a provider requires payment details. Free quotas can
suspend service or builds; cold starts and ephemeral storage remain limitations.

`render.yaml` explicitly selects `plan: free`, Python, `main`, and
`autoDeployTrigger: "off"`. Root `previews.generation: "off"` disables Blueprint
preview environments. Service `previews: {}` deliberately omits `generation`:
Render documents omission as disabling service PR previews (service-level `off`
is not a supported generation value). Do not enable either preview mechanism.
Free compute is a single instance; there is no autoscaling configuration.

**Blueprint Auto Sync is a separate dashboard setting.** Set the Blueprint's
Settings → Auto Sync to **No** and verify it before subsequent repository pushes.
The service's auto-deploy switch does not disable Blueprint synchronization.
Do not invent an `autoSync` YAML field. Manual sync can change resources and deploy
them, so it also needs explicit approval. Creation/initial approval can deploy
even when subsequent automatic deploys are disabled.

Vercel uses project root `frontend`, `dist` output, and
`git.deploymentEnabled: false` for all branches, including Dependabot and PR
branches. This disables automatic Git deployments, not an explicitly requested
initial import/deployment. Do not add deploy hooks or prebuilt-artifact uploads
that bypass the approved build checks. No provider connection is made in Phase 8.

#### Runtime and backend configuration

Render selects Python **3.11.18** explicitly. Its build creates `.venv-render`,
upgrades that environment's pip to **26.3**, removes setuptools, installs only
wheels from official PyPI using the existing requirements/constraints, then runs
`pip check`. Both startup validation and Uvicorn use `.venv-render/bin/python`.
The environment is provider-local; do not run this build command over local
development environments. No audit tooling is installed into the service.

Startup requires Render's `PORT` and a single valid HTTPS `.vercel.app` CORS
origin. Missing/invalid configuration blocks startup. Uvicorn binds `0.0.0.0`
with **one worker**, proxy headers disabled, access logs/server header disabled,
and the existing logging configuration. Health checks use `/api/health`.
The existing unknown-client bucket, service limits, 512 KiB body limit, model
validation and PDF guard remain unchanged. Client-IP trust remains false until
the actual Render proxy chain is verified in Phase 9.

Select **Node 24.x** in Vercel's project settings; the verifier rejects other
majors. Vercel controls minor/patch updates, so this does not promise the local
24.23.0 build. Record actual Node/npm versions in provider build evidence. Likewise,
Render's Linux Python and linked OpenSSL/native libraries are not the private Mac
installation. Provider runtime compatibility, pip inventory/setuptools absence,
TLS linkage and known native-library limitations need Phase 9 evidence. Do not
silently change dependency pins or install a new runtime to mask a failure.

#### Mandatory frontend deployment checks

`frontend/vercel.json` installs with `npm ci --no-audit --no-fund` and runs exactly:

```bash
node scripts/verify-deployment-config.mjs --preflight && npm run build && node scripts/verify-deployment-config.mjs --postbuild
```

The preflight checks the complete approved configuration, command chain, routing,
headers, disabled Git deployments and normalized HTTPS `.onrender.com` API origin.
It does not prove that a syntactically valid domain is assigned to this project:
the owner must confirm that in the provider dashboard. The normal build runs
TypeScript and Vite. Postbuild compares all five security headers and the origin
against `dist/security-headers.json`, verifies asset hashes/build identity, checks
the runtime bundle includes that origin, and rejects missing, extra or symlinked
output files. Any error exits nonzero. Nothing rewrites or repairs `vercel.json`.

`deploymentRoutes(origin)` returns the fixed ordered route policy;
`verifyDeploymentConfig(config, apiBaseUrl, mode, directory)` validates a parsed
config and, for `--postbuild`, that directory's build, returning the normalized
origin or throwing. The CLI reads the real config/environment, invokes that
function and returns failure on errors. Tests use temporary fixtures only.

The global route applies the five security headers and `no-cache`. Hashed JS/CSS
assets get immutable caching, then the filesystem phase serves existing files.
Unmatched `/assets`, `/api`, dotted and percent-encoded paths return 404 with
`no-cache`; only remaining extensionless SPA paths fall back to `/index.html`.
Missing assets therefore cannot receive successful HTML with immutable caching.
Vercel still supports but deprecates the `filesystem` route handle. It is used
here to distinguish existing hashed assets from missing ones before fallback.
Do not replace this ordered policy with a blanket SPA rewrite. Provider-generated
errors and actual CDN header/cache behaviour still require live Phase 9 checks.

GitHub CI keeps its unchanged `npm run build` and `https://backend.example.test`
placeholder. Deployment preflight rejects that placeholder. The existing CI-run
security test file now checks the mandatory command and verifier failure cases;
there is no CI environment flag that skips deployment verification. An authorized
administrator can still change the provider configuration, so confirm the actual
build log executes both gates before accepting a deployment.

#### Safe Phase 9 order and rollback

1. Obtain separate approval for provider access, free-resource creation and any
   initial deployment attempts. Confirm eligibility, no payment methods, selected
   Free/Hobby plans and the approved repository/commit first.
2. Obtain the actual assigned Render and Vercel domains from their dashboards.
   A desired service name is not evidence of its assigned hostname. If the UI
   combines creation with deployment, explain that action and obtain approval
   before proceeding. An unconfigured initial build may intentionally fail.
   If domains cannot yet be established, stop; do not guess them to unblock it.
3. Supply only the confirmed Vercel origin as `CORS_ALLOWED_ORIGINS` (a `sync: false`
   input in the Blueprint). Phase 9D binds the literal Vercel CSP to the confirmed
   Render HTTPS origin. Set `VITE_API_BASE_URL`
   to the same origin in the Vercel production environment. No wildcards or
   automatic preview-origin allowances. Configuration changes go through a PR.
4. Confirm both Render auto-deploy and Blueprint Auto Sync are off, Vercel Git
   deployments are disabled, and the exact build command is effective. Review
   and manually deploy an approved revision only after CI passes. Do not upload
   the GitHub CI placeholder build as a production artifact.
5. Verify real HTTPS health, CORS, CSP, headers, missing-asset 404s/caching, frontend
   workflows/PDFs, provider runtime inventory and cold starts. Client-IP trust
   remains unverified unless direct deployment evidence establishes it.

Phase 8 used `connect-src 'none'` to block deployment before origin confirmation.
Phase 9D binds the exact confirmed backend origin; missing or mismatched build
environment values still fail preflight. No live frontend verification is implied.
If a deployment fails, keep automatic deployments off and retain logs/configuration
evidence. Restore a previously approved deployment only after checking that its
origins and policies still match, or suspend the service until a reviewed fix is
ready. Never weaken CSP/CORS, bypass CI or upgrade to a paid plan as recovery.

Configuration verification uses the current official
[Render schema](https://render.com/schema/render.yaml.json) and
[Vercel schema](https://openapi.vercel.sh/vercel.json), plus semantic checks against
the [Render Blueprint specification](https://render.com/docs/blueprint-spec),
[Auto Sync documentation](https://render.com/docs/infrastructure-as-code#disabling-automatic-sync)
and [Vercel routing specification](https://vercel.com/docs/project-configuration/vercel-json).
Schema validation alone does not establish account eligibility or deployed routing.
Local Phase 8 verification passed 22 frontend tests (15 existing and seven new),
with zero failures or skips, and TypeScript plus the production build retained
the GitHub CI placeholder origin. Both official schemas accepted the configuration
and rejected invalid-value negative controls. Render shell syntax, six startup
origin cases and the missing-origin build guard passed without running an install
or server. Routing checks model the documented route order; they do not execute
Vercel's CDN. Existing bundle-size warnings remain; an additional out-of-project
output warning came from building into temporary storage to preserve local `dist`.
No provider CLI, additional dependency or account is needed for local checks:

```bash
env PATH="$HOME/.local/share/cloud-security-phase7c/nvm/versions/node/v24.23.0/bin:$PATH" node --test frontend/tests/security-policy.test.mjs
env PATH="$HOME/.local/share/cloud-security-phase7c/nvm/versions/node/v24.23.0/bin:$PATH" VITE_API_BASE_URL=https://backend.example.test npm --prefix frontend run build
# Expected failure when the required environment value is missing:
env -u VITE_API_BASE_URL PATH="$HOME/.local/share/cloud-security-phase7c/nvm/versions/node/v24.23.0/bin:$PATH" node frontend/scripts/verify-deployment-config.mjs --preflight
```

### Phase 9D production origins and hosting evidence

Confirmed by the owner:

- Frontend: `https://cloud-security-visualiser.vercel.app`
- Backend: `https://cloud-security-visualiser.onrender.com`
- Vercel Hobby project uses root `frontend` and the Vite preset. Its initial build
  cloned `main` at `dbeecb1`, installed 70 packages, then was intentionally blocked
  by deployment preflight. The assigned production domain showed No Deployment.
- Render Blueprint was created from the public repository URL without granting
  Render GitHub account access. Commit `dbeecb1` deployed in 1 minute 18 seconds;
  Free compute, Live status, Blueprint Auto Sync No and service Auto-Deploy Off
  were confirmed. `CORS_ALLOWED_ORIGINS` already equals the frontend origin above.
- Neither provider has a payment method or paid subscription.

These are user-confirmed hosting observations, not independently inspected logs
or proof of live security behaviour. Phase 9D changes only the frontend origin
binding, its regression tests and this documentation. No Render file change is
needed. The Phase 9A explicit startup conditional remains intact. No provider
settings or deployments are changed by this local implementation.

The deployment tests now build against the confirmed backend origin and exercise
both successful CLI preflight and rejection of missing, empty, CI-placeholder or
other Render origins. Existing weakened-policy, routing, cache and asset-integrity
rejections remain. Ordinary GitHub CI builds retain their placeholder origin.

After separate approval, in Vercel open this project → Settings → Environment
Variables. Add or edit `VITE_API_BASE_URL` with the exact value
`https://cloud-security-visualiser.onrender.com` (no quotes, path or trailing slash).
Select **Production only**, save, and decline any redeploy prompt. This public
API origin is compiled into the browser bundle; it is not a secret. The saved
value applies to a subsequent explicitly approved production build. Keep Git
automatic deployments and previews disabled. See Vercel's
[environment-variable instructions](https://vercel.com/docs/environment-variables/managing-environment-variables).

Initial Vercel install warnings do not currently justify a repository change:

- `Unknown env config "cache-dir"`: npm documents `cache` as its cache-location
  setting. No repository npm configuration sets `cache-dir`; its external source
  is not established. Installation continued. Record the provider npm version
  and inspect the originating setting if it becomes a failure; do not suppress
  warnings or change unrelated Python audit `--cache-dir` arguments.
- `esbuild@0.28.2 postinstall not yet covered by allowScripts`: this version is in
  the lockfile. Current npm policy can block an unapproved install script with a
  warning. esbuild documents that its optional platform binary can still work
  without the install script. The initial preflight failure prevented a hosted
  Vite build, so hosted compatibility remains unverified. Do not approve scripts,
  disable protections or change dependencies merely to remove the warning. If a
  later approved build fails, inspect its exact npm version, policy and binary
  availability and obtain approval before any required change.

References: [npm configuration](https://docs.npmjs.com/using-npm/config/),
[esbuild installation behaviour](https://esbuild.github.io/getting-started/#additional-npm-flags).
Local Phase 9D verification passed all 22 frontend security tests (zero failures
or skips), including the CI-placeholder build cases. The exact deployment command
passed preflight, TypeScript checking, production build and postbuild with the
confirmed backend origin in a temporary copy using existing dependencies. Local
`frontend/dist` was preserved. The existing large-bundle warning remains.

Actual provider routing, headers, caching, runtimes, deployment controls and
client-IP trust remain pending live verification; keep proxy-header trust disabled.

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

## Dependency security and CI (Phase 7B)

`.github/workflows/ci.yml` runs on pushes to `main` and pull requests targeting
`main`. It has two independent jobs on standard `ubuntu-24.04` GitHub-hosted
runners, each with a 15-minute timeout. Superseded runs are cancelled. **CI does
not deploy anything.** It needs no repository secrets or external credentials.
Standard hosted runners are free for this public repository; do not select paid
larger runners, paid services or storage. The project budget remains **₹0**.

The workflow grants only `contents: read`, disables persisted checkout credentials,
and pins the three official actions to verified full commit SHAs with release
comments. It uses `pull_request`, never `pull_request_target`, and does not insert
pull-request text into shell commands. It uploads no artifacts and restores or
saves no dependency caches. Package-manager/advisory HTTP data used within a run
stays on the disposable runner; pip's package cache and setup-node's automatic
package-manager caching are disabled.

| Job | Checks |
|---|---|
| `backend` | Existing Python pin; isolated application install with existing constraints; `poppler-utils` and `pdftotext` presence; `pip check`; full unittest suite; isolated audit-tool install; audits of both complete environments |
| `frontend` | Existing Node pin; `npm ci`; frontend security tests; TypeScript and Vite production build; complete npm dependency audit including development dependencies |

The build-only API origin is `https://backend.example.test`. The build does not
contact it and the resulting artifact is not a deployment artifact. The PDF
utility is installed before testing so PDF text assertions do not silently skip
because `pdftotext` is absent.

### Audit coverage and failures

`requirements-dev.txt` pins `pip-audit==2.10.1`. Install it separately from the
application, so the scanner cannot change the dependency versions under test.
Its transitive dependencies are resolved at installation time and are themselves
audited; this tooling file is not a complete hash-verified lockfile.

The Python audit step queries each environment's own interpreter for its installed
package names, versions and site-package paths. `package_key(package)` converts a
package record to a normalized `(name, version)` pair, so hyphen/underscore/case
differences do not create false mismatches. The workflow compares the complete
inventory with `pip-audit --strict --format json --path ...` results, including pip
and any installed setuptools. Missing, additional, duplicate, skipped or version-mismatched
records fail coverage. The application and scanner environments are both checked,
even if the first audit fails.

Both jobs still run their audit steps after successful dependency installation
when tests or the build fail, unless the workflow is cancelled. A failed audit
tool installation fails the backend job; it cannot become a clean audit.

- **Clean:** valid complete output, matching Python inventory, no vulnerabilities,
  and a successful tool exit.
- **Vulnerabilities:** findings are printed as JSON and fail the job. All npm
  severities, including informational findings, block the job.
- **Incomplete coverage:** skipped/missing Python packages or incomplete npm
  result metadata fail the job.
- **Infrastructure failure:** network errors, timeouts, malformed output and
  unexpected exit statuses fail the job as incomplete, not as clean results.

There are no ignored advisories, automatic fixes or `continue-on-error` security
steps. An audit finds known package advisories; it does not prove exploitability,
detect all malicious packages, audit the operating system or replace runtime
security maintenance. `pip check` checks compatibility, not vulnerabilities.

### Local verification without changing existing installations

From the repository root, use the pinned Python and create temporary environments.
On the Phase 7C Mac, first set `python_bin` to the private interpreter shown below;
elsewhere set it to the verified Python 3.11.18 executable:

```bash
verification_dir="$(mktemp -d)"
"$python_bin" -I -c 'import sys; assert sys.version_info[:3] == (3, 11, 18)'
for environment in app-venv audit-venv; do
  "$python_bin" -B -m venv "$verification_dir/$environment"
  "$verification_dir/$environment/bin/python" -m pip install --no-cache-dir --only-binary=:all: pip==26.3
  "$verification_dir/$environment/bin/python" -m pip uninstall --yes setuptools
done
"$verification_dir/app-venv/bin/python" -m pip install --no-cache-dir --only-binary=:all: -r requirements.txt
"$verification_dir/audit-venv/bin/python" -m pip install --no-cache-dir --only-binary=:all: -r requirements-dev.txt
"$verification_dir/audit-venv/bin/python" -m pip check
command -v pdftotext  # Required for PDF content checks; do not accept missing-tool skips.
"$verification_dir/app-venv/bin/python" -m pip check
"$verification_dir/app-venv/bin/python" -B -m unittest discover -s tests -v
```

Run the exact Python audit/coverage logic from the workflow, using the temporary
environments above. This command needs network access. A failure must be reviewed;
it must never be treated as a clean result:

```bash
RUNNER_TEMP="$verification_dir" "$verification_dir/app-venv/bin/python" -B - <<'PY'
from pathlib import Path
import yaml
workflow = yaml.safe_load(Path('.github/workflows/ci.yml').read_text())
code = workflow['jobs']['backend']['steps'][-1]['run']
exec(compile(code, '.github/workflows/ci.yml:python-audit', 'exec'))
PY
```

For individual diagnostic audits, use the separate scanner with `--strict
--format json --path <target-site-packages> --cache-dir <temporary-directory>`.
Obtain the target path with that environment's Python:
`python -c 'import sysconfig; print(sysconfig.get_path("purelib"))'`. Do not audit
only `requirements.txt` and assume that packaging tools were included.

Copy frontend source into the temporary directory before installing or building.
On the Phase 7C Mac, select the private Node binary with the subshell PATH shown
below instead of the two general nvm selection commands:

```bash
mkdir "$verification_dir/frontend"
tar -C frontend --exclude=node_modules --exclude=dist --exclude='*.tsbuildinfo' --exclude='.env*' -cf - . | tar -C "$verification_dir/frontend" -xf -
source "$NVM_DIR/nvm.sh"
nvm use
(
  cd "$verification_dir/frontend"
  npm ci --no-audit --no-fund
  node --test tests/security-policy.test.mjs
  VITE_API_BASE_URL=https://backend.example.test npm run build
  npm audit --json --package-lock-only --include=dev --include=optional --include=peer --audit-level=info
)
```

The production build includes TypeScript checking. Do not run `npm audit fix` or
upgrade packages just to make a check green. Local macOS verification does not
establish Linux runner compatibility or actual GitHub event execution.

### Dependency updates and manual GitHub settings

#### Hosted CI verification — user-confirmed

The project owner confirmed successful GitHub Actions execution for commit
`8a879f2`, workflow run **#2**: overall duration **39 seconds**, backend job
**passed in 37 seconds**, frontend job **passed in 24 seconds**. The owner manually
inspected the backend tests, frontend security tests, Python audits and npm audit
logs and confirmed that all passed, with zero known vulnerabilities reported.
This is user-confirmed hosted CI evidence; the assistant did not independently
retrieve the run logs or repeat the checks. Package audit results do not resolve
the separately documented native-library limitations.

#### Phase 7E settings evidence and protected-branch verification

Evidence: owner-supplied GitHub settings screenshots and a read-only API report
collected at `2026-12-03T12:01:46.589518+00:00` (17:31:46 IST). The assistant reviewed
these results; it did not independently authenticate to GitHub. The repository is
public, its default branch is `main`, and no paid feature was enabled by this work.

| Control | Verified configuration |
| --- | --- |
| Dependency graph | On in the supplied screenshot |
| Dependabot alerts | Enabled; API returned HTTP 204 |
| Dependabot security updates | Enabled and not paused |
| Secret scanning / push protection | Both enabled |
| Actions policy | Selected actions: owner actions and GitHub-created actions allowed; Marketplace verified creators disabled; additional patterns empty |
| Action pins | Full-length commit SHA required |
| Workflow token | Default read-only; workflow PR creation/approval disabled |
| Fork workflow approval | Required for all external contributors |
| Ruleset | `Protect main`, ID `28641002`, active; complete API listing returned this one ruleset |
| Branch target | Default branch (`main` at collection time), no exclusions |
| Required checks | `backend` and `frontend`, both bound to integration ID `15368`; branch must be up to date |
| Pull requests | Required; zero approving reviews; all review threads must be resolved |
| Review details | No code-owner, last-push or additional named-reviewer requirement; stale-review dismissal disabled |
| Branch integrity | Deletion and force pushes blocked; check enforcement also applies on target-branch creation |
| Bypass | Empty list explicitly returned by the API and shown in the screenshot |
| Merge methods | Ruleset allows merge, squash and rebase; repository-level availability still governs the actual PR UI |

The extra-approval flag for unattributed changes is enabled. GitHub documents this
as an additional approval for Copilot PRs without a human collaborator when a
nonzero approval count is required; this ruleset's count is zero. See the
[ruleset API reference](https://docs.github.com/en/rest/repos/rules).

The supplied Branches settings screenshot shows no classic branch protection
rules configured. The API's HTTP 404 for classic `main` protection is consistent
with that screenshot, but alone does not prove the absence of all classic rules.

Remaining evidence limits:

- Hosted run #2 preceded verification of these restrictions. A real documentation
  PR must still demonstrate both required jobs passing and the normal merge path
  without bypass. Verify the check publisher against integration ID `15368` in
  that PR; the supplied report contains the ID, not the app's display name.
- A same-repository PR does not exercise the external-fork approval policy.
- One Dependabot auto-triage rule is enabled in the screenshot, but its criteria
  and dismissal behaviour were not supplied. Dependency coverage of constraints
  and development-tool requirements still needs real Dependabot evidence.
- Secret scanning non-provider patterns and validity checks are disabled. CodeQL,
  automatic dependency submission and malware alerts are not enabled in the
  screenshots; none was added to the approved minimal configuration. These
  settings and package audits do not establish absence of all vulnerabilities.
- Last owner-reported Dependabot branch statuses: Vite 8.4.0 had 1/2 successful
  checks; Cytoscape 3.35.0 had 2/2. Their security-update classification is
  unconfirmed. The supplied PR-list screenshot shows no matching open PRs and
  does not refresh those branch statuses. No update code was investigated and
  neither branch was modified, merged or deleted.

Phase 7E remains incomplete until the documentation PR and its resulting `main`
run are verified. Record the PR URL, tested commit, CI run URLs and conclusions;
do not substitute an earlier successful run for checks on the latest PR revision.

#### Normal development and emergency recovery

Work on a separate branch, review the diff, and commit only intended files.
For this first PR, use `docs/phase7e-verification` and stage only `README.md`, never
`git add .`. Push that branch and open a PR targeting `main` only after approval.
A branch keeps proposed edits separate; a commit saves them; a PR requests their
review and CI checks before they enter `main`. Check the PR's Files changed tab,
wait for both required jobs to succeed, resolve review threads, and refresh the
branch if `main` advances. Recheck CI after any new commit. Merge only with explicit
owner approval and without bypass, then verify the resulting `main` workflow run.

If merging is blocked, first identify the exact pending check, unresolved thread,
out-of-date branch or rule. Fix failures through the PR; do not disable protection
to make a failed build merge. There is no preconfigured emergency bypass. If a
confirmed ruleset or Actions-policy mistake blocks legitimate work, an authorized
administrator must separately approve and record a narrowly scoped settings
correction, retain the prior values, and verify enforcement afterwards. If any
temporary relaxation is explicitly authorized, restore it immediately after
recovery and record why it was needed. Do not add a bypass, force-push, or delete
`main` as part of routine recovery. Undo an incorrect merged documentation change
with a reviewed revert PR. Preserve local runtime environments and rollback backups.

Dependabot checks pip at `/`, npm at `/frontend`, and GitHub Actions at `/` weekly
on Monday at 09:00 Asia/Kolkata, with at most two open version-update PRs per
ecosystem. There is no grouping or automatic merging. Security-update PRs have
separate GitHub limits; the version-update limit is not a cap on security alerts.

Review Python updates across `requirements.txt`, `constraints.txt` and
`requirements-dev.txt` together. Keep npm's manifest and lockfile synchronized.
Preserve action SHA pins and version comments. Review release notes, install
cleanly, run tests/builds and both audits, then merge manually. Dependabot's actual
handling of `-c constraints.txt` and the development-tool file must be verified
through real update PRs; configuration alone does not prove complete coverage.
Runtime pins and embedded packaging-tool bootstrap versions need explicit review.

The settings above were configured manually by the owner. Local workflow files
alone do not enable repository security settings. No repository secrets are needed
for this CI workflow. Keep the existing empty bypass list and recheck settings
after any approved policy change.

The root ignore rules cover `.env` and `.env.*` at every repository depth while
allowing deliberately public `.env.example` templates. Templates and `VITE_*`
variables must never contain secrets. Ignore rules do not remove already tracked
files or scan Git history. Existing untracked Postman files were not modified or
ignored; review exported environments, authorization data and saved responses
before explicitly staging them. A limited filename/content check is not a full
secret scan. Avoid blanket `git add .` while those files remain unreviewed.

### Phase 7B baseline findings

Phase 7B local verification on 2026-12-02 passed 166 backend tests (no skips),
15 frontend security tests, TypeScript and the production build. Complete Python
audits intentionally failed: the fresh application environment covered 29 packages
and found issues in `opentelemetry-api 1.45.1`, `pip 24.0` and `setuptools 65.5.0`;
the separate scanner environment covered 30 packages and found issues in pip and
setuptools. The unchanged existing environment covered 29 packages and found
issues in OpenTelemetry and setuptools; its pip 26.2.2 had no reported findings.
Some advisory records repeat the same ID: count unique IDs when reporting issues.
The npm lockfile audit included development dependencies and reported zero findings.

The Phase 7B findings included:

- OpenTelemetry: CVE-2026-126360 (fixed in 1.45.2).
- Fresh-environment pip: CVE-2025-8869, CVE-2026-1703, CVE-2026-3219,
  CVE-2026-6357, CVE-2026-8643 and CVE-2026-13346.
- Setuptools: CVE-2022-40897, CVE-2024-6345, CVE-2025-47273,
  CVE-2026-59890 and GHSA-xmj3-9gf7-h52w.
- Python 3.11.9 is an outdated patch. Node 24.22.2 also predates newer security fixes.

No remediation was applied in Phase 7B. Phase 7C subsequently verified the
replacement environments described below. The existing project environments
still retain their original versions and findings pending approved migration.

Python 3.11.18 is source-only: official 3.11 binary installers ended at 3.11.9.
Its source build, private TLS library and dependency wheels were verified on this
Apple Silicon Mac in Phase 7C. Newer supported Python minors provide longer support but
require broader compatibility testing. GitHub's Python manifest lists a 3.11.18
Ubuntu 24.04 build; Render documents support for released versions through
`.python-version`. Neither fact establishes a successful project deployment.

References: [Python 3.11.18](https://www.python.org/downloads/release/python-31118/),
[Python support lifecycle](https://devguide.python.org/versions/),
[GitHub Python builds](https://github.com/actions/python-versions/blob/main/versions-manifest.json),
[Render Python versions](https://render.com/docs/python-version),
[Node 24.22.3 security release](https://nodejs.org/en/blog/release/v24.22.3),
[Node 24.23.0](https://nodejs.org/en/blog/release/v24.23.0).

At the Phase 7B checkpoint, still pending: clean Linux CI execution, real push/PR and Dependabot behavior,
manual GitHub settings, existing-environment migration, native-library advisory
follow-up, production browser CORS,
application functionality under production CSP, Render proxy/client-IP trust,
request timeout handling and direct deployed-backend request-size verification.
Existing automated body-size tests and manual frontend file-size rejection are
separate evidence. Earlier user-verified local workflows remain recorded; they
were not repeated as browser tests here. **Phase 7 is not complete while these
phase-specific vulnerability and remote CI checks remain open.**

### Phase 7C isolated verification and maintenance

Installation and tests completed on 2026-12-02; recovery and final documentation
review completed on 2026-12-03. Successful suites were reused during recovery.
The five Phase 7C files are `.python-version`, `.nvmrc`, `constraints.txt`,
`.github/workflows/ci.yml` and this README. Earlier Phase 7B work remains intact.
No application functions, graph algorithms or frontend dependencies changed.

The application constraint moves OpenTelemetry API from 1.45.1 to 1.45.2.
Both new environments bootstrap pip 26.3 and remove setuptools. Wheel-only
installation, `pip check`, the application suite and working audit tooling
establish that setuptools is unnecessary for this tested dependency set.
The approved setuptools 84.2.1 fallback was not needed. If a future dependency
requires it or lacks a compatible wheel, stop and review rather than silently
reintroducing an old build tool. CI performs the same bootstrap before installing
dependencies and retains complete inventory-checked audits, including pip.

#### Mac runtime locations and source integrity

Everything installed for this verification is under
`$HOME/.local/share/cloud-security-phase7c` (about 1.6 GiB including sources,
build outputs, caches and verification copies):

| Component | Relative location | Verification |
|---|---|---|
| pyenv v2.8.15 | `pyenv/` | Official commit `03ffc48ef3cd33808899773df586f3cc7f74470a`; lightweight tag, no tag-signature claim |
| OpenSSL 3.5.10 | `openssl-3.5.10/` | Official checksum and OpenPGP signature; about 19 MiB |
| Python 3.11.18 ARM64 | `pyenv/versions/3.11.18/` | Official checksum matched pinned pyenv recipe; OpenPGP signature; about 261 MiB |
| Node 24.23.0 ARM64, npm 11.21.3 | `nvm/versions/node/v24.23.0/` | nvm SHA-256 verification; publisher signature not independently verified |
| Application / audit environments | `verification/app-venv/`, `verification/audit-venv/` | Fresh environments; no existing environment replaced |
| Frontend verification copy | `verification/project/frontend/` | Separate `node_modules` and build output |
| Evidence | `logs/`, `downloads/` | Command traces, build/test/audit logs, archives, checksums and signatures |

Verified archive SHA-256 values:

```text
openssl-3.5.10.tar.gz
809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03
Python-3.11.18.tar.xz
9120e0a653868f6e3698d36cdd99e5a58903ec9469e448f21d98f7b16d8fa290
node-v24.23.0-darwin-arm64.tar.xz
4826b81554389e505b393282725544a0dbf3604701d6a1f3701810632200c017
```

OpenSSL's signing primary-key fingerprint was
`B146647E45A7B33947AB226B2A2C87D161692D40`; Python's was
`A035C8C19219BA821ECEA86B64E628F8D684696D`. Fingerprints were checked against
upstream-published references before signature verification using the existing
GPG tool and a private keyring. GPG reported good signatures and undefined local
owner trust; no personal trust certification was added. A checksum confirms
matching bytes; a signature additionally checks the signing key. These are
distinct checks, neither a guarantee that software has no vulnerabilities.

The existing nvm script was sourced with a private `NVM_DIR` for installation.
This preserves the original nvm default alias `24` and its resolved runtime.
No Homebrew package, shell startup file, global runtime default, project `.venv`
or project `frontend/node_modules` was modified. No sudo was used on the Mac.

Select the verified runtimes explicitly; run these from the repository root:

```bash
runtime_root="$HOME/.local/share/cloud-security-phase7c"
python_bin="$runtime_root/pyenv/versions/3.11.18/bin/python3.11"
app_python="$runtime_root/verification/app-venv/bin/python"
"$python_bin" -I -B -c 'import sys,ssl; print(sys.version); print(ssl.OPENSSL_VERSION)'
"$app_python" -B -m unittest discover -s tests -v
(
  export PATH="$runtime_root/nvm/versions/node/v24.23.0/bin:$PATH"
  cd "$runtime_root/verification/project/frontend"
  node --test tests/security-policy.test.mjs
  VITE_API_BASE_URL=https://backend.example.test npm run build
)
```

To exercise the isolated application without replacing `.venv`, start
`"$app_python" -m uvicorn main:app --host 127.0.0.1 --port 8000 --workers 1 --no-proxy-headers --no-access-log --no-server-header --log-config logging_config.json`.
In a second terminal use `curl --fail http://127.0.0.1:8000/api/health`.
Start the private frontend copy with `npm run dev -- --host 127.0.0.1` inside the
same Node-selection subshell and open Vite's printed URL. These are manual
exercise instructions, not a claim of new browser verification.

#### Saved results, skips and warnings

| Check | Saved result |
|---|---|
| OpenSSL suite | PASS; 349 test files, 4,486 tests; 25 skipped recipes for unavailable/build-specific features |
| Python runtime smoke checks | PASS; ARM64, private TLS linkage, 128 loaded CA certificates, verified PyPI HTTPS, SQLite/readline/hashlib/ctypes/compression and temporary venv creation |
| CPython regression groups | All 8 OK; runner reports 1,466 tests run, 120 skipped, no failures/errors |
| Backend | 166 passed; 0 failures, errors or skips, including PDF content tests with `pdftotext` |
| Frontend security | 15 passed; 0 failures, skips or cancellations |
| TypeScript and production build | Passed |
| CI verification cases | 27 passed; 0 failures, errors or skips |
| Application Python audit | All 28 installed packages covered; zero findings |
| Audit-tool Python audit | All 29 installed packages covered; zero findings |
| npm audit | 120 dependencies in metadata; all severity counts zero |

The CPython skips are recorded individually in `logs/cpython-tests-verbose.log`:
platform-specific tests, unavailable legacy TLS/debug features, tests disabled
upstream, resource-intensive memory/CPU/walltime tests, external network/urlfetch
tests, and environment/locale conditions. No entire regression group was skipped.
External PyPI HTTPS was checked separately. This is not a claim that all optional
CPython resource modes were exercised. OpenSSL skip reasons are in
`logs/openssl-tests.log`; optional FIPS/compression and other unavailable features
were not enabled solely to suppress skips.

Recorded warnings: 560 Python build warning lines (mostly repeated duplicate
rpaths and a not-yet-created installation library path; also obsolete
`-single_module`, missing `/usr/lib/termcap`, and private pip scripts outside PATH),
one backend Starlette/httpx deprecation warning, Vite's existing chunk-size warning,
and GPG's local-owner-trust notices. Required runtime modules and final TLS linkage
passed verification. No dependency or build settings were changed to hide warnings.

#### Native libraries and remaining security concerns

`otool -L` confirms `_ssl` and `_hashlib` load the private OpenSSL 3.5.10 libraries.
Other modules still load Homebrew SQLite 3.53.4, readline from the 8.3.3 keg
(runtime API reports 8.3), and xz/liblzma 5.8.3. macOS supplies zlib (reports
1.2.12), bzip2, libffi and ncurses; Python bundles Expat 2.9.0. OS library version
strings alone do not establish Apple's backport status. Future Homebrew changes
can affect these shared dependencies even though this installation changed none.

- Installed liblzma 5.8.3 is in the affected range for
  [GHSA-5qpq-xqfv-j9pg](https://tukaani.org/xz/invalid-write-after-reinit.html).
  It requires a specific decoder reinitialization sequence after allocation
  failure; upstream says .xz and raw-stream decoders are unaffected. Fixed in
  5.8.4. Application exploitability was not demonstrated; no upgrade was approved.
- Node's `process.versions.openssl` reports **3.5.9**, independent of private
  Python OpenSSL. The [December 1 OpenSSL advisory](https://openssl-library.org/news/secadv/20261201.txt)
  includes low-severity CVE-2026-120666, fixed in 3.5.10, involving AES-SIV with
  authenticated data supplied after plaintext. Node-specific reachability and
  backport status have not been established. A private Python OpenSSL upgrade does
  not patch Node's bundled library; follow upstream Node releases and review any
  further runtime change separately. The advisory's OpenSSL 4-only issues must
  not be attributed to this Node build solely from that advisory.
- Shared Homebrew OpenSSL 3.6.3 remains untouched, has known advisories, and belongs
  to an unsupported branch. Other software using it is not remediated here.
- The base private Python and its `ensurepip` wheels retain pip 24.0 and setuptools
  79.0.1. They are bootstrap tooling, not the two clean audited environments.
  Do not use the base interpreter's pip to install application packages. Every
  newly created venv needs the explicit pip upgrade and setuptools removal above.
  Existing project environments also retain their original findings until migration.

Package audits cover installed Python/npm packages, not all native code, bundled
runtime components or the OS. The runtime as a whole is not declared vulnerability-free.

#### Maintenance and original Phase 7D migration plan

For private OpenSSL maintenance, check the official
[support/download page](https://openssl-library.org/source/) and
[advisories](https://openssl-library.org/news/vulnerabilities/), then record the
installed version with `"$runtime_root/openssl-3.5.10/bin/openssl" version -a`.
Rebuilding for an approved update requires a new sibling installation directory:
verify the new release checksum and signature, build and run `make test`, install
with private `--prefix`, `--openssldir` and `--libdir=lib`, then rebuild Python with
explicit `--with-openssl`, rpath, include and library paths. Keep Homebrew/MacPorts
autodiscovery disabled and explicitly supply the retained dependencies. The exact
original commands and flags are saved in `logs/runtime-build-commands.log`.
Do not replace live libraries in place or blindly replay a trace as a script.
Repeat TLS/linkage checks, CPython tests, fresh environment bootstrapping, application
tests and complete audits before selecting a replacement. Retain the old prefix
until its users have been migrated; dependency failure requires review, not fallback.

The private CA bundle was copied from `/etc/ssl/cert.pem`; it does not follow
macOS Keychain additions automatically. After a trusted OS CA-bundle update,
refresh only the private copy, first validating the candidate with the new Python:

```bash
ca_dir="$runtime_root/openssl-3.5.10/ssl"
cp /etc/ssl/cert.pem "$ca_dir/cert.pem.candidate"
"$python_bin" -I -B - "$ca_dir/cert.pem.candidate" <<'PY'
import ssl, sys, urllib.request
context = ssl.create_default_context(cafile=sys.argv[1])
assert context.check_hostname and context.verify_mode == ssl.CERT_REQUIRED
assert context.cert_store_stats()['x509_ca'] > 0
with urllib.request.urlopen('https://pypi.org/simple/pip/', context=context, timeout=30) as response:
    assert response.status == 200
PY
# Proceed only if validation succeeded; preserve the old bundle for rollback.
```

After successful validation, copy `cert.pem` to `cert.pem.previous`, replace it
with the candidate in the same directory, and repeat the default-context HTTPS
check. Restore `cert.pem.previous` if it fails. Never disable certificate or
hostname checks, and do not import an arbitrary downloaded CA bundle.

The original Phase 7D plan required explicit approval: first review the native-library and bootstrap
tooling concerns above; then create any replacement venv at its final intended
path and select it explicitly. Do not move a prepared venv: its scripts contain
absolute interpreter paths. Keep the old `.venv` intact for rollback. Preserve
the old frontend installation before an approved `npm ci` migration; select Node
explicitly, verify complete audits/tests/builds again, and perform the agreed
manual browser workflows. No migration, global switch or removal happened in 7C.

Rollback before migration means stop processes using the private runtimes and
return to the original executable paths; the old environments are still present
(with their original vulnerabilities). Stop only the task's private GPG agent
with `gpgconf --homedir "$runtime_root/gnupg" --kill all` before optional cleanup.
Remove the dedicated Phase 7C directory only when no venv or process still depends
on it. Preserve logs first. Revert repository edits using the Phase 7C-specific
diff or saved pre-7C copies, never `git reset --hard`, which would discard Phase 7B
and unrelated work.

Linux CI uses `actions/setup-python` and `actions/setup-node`, the version files,
and the explicit bootstrap in the workflow; it does not use this Mac prefix or
Mac build flags. GitHub runner execution was subsequently confirmed by the owner
in the hosted CI record above. Future Render deployment, including its native TLS
libraries and proxy trust, remains a separate verification requirement.
No deployment or GitHub settings changes were performed.


### Phase 7D local development

The approved migration creates `.venv-phase7d/` directly at its permanent path,
using the existing private Python 3.11.18 and OpenSSL 3.5.10. Its application
packages match the Phase 7C inventory, including pip 26.3; setuptools is absent.
Frontend dependencies are installed from the unchanged lockfile with private
Node.js 24.23.0 and npm 11.21.3. The original `.venv` remains unchanged.
Both `.venv-phase7d/` and `.phase7d-backup/` are ignored by Git.

Migration commands, inventories, audit reports, test output and integrity evidence
are retained under `.phase7d-backup/`. Its `install.sh` records the actual install
commands and is intentionally not rerunnable over an existing environment.
`node_modules/` and `dist/` inside that backup are the original frontend copies;
their contents were verified before replacement installation. Do not overwrite or
remove them while rollback is required. Do not relocate the new virtual environment:
its launchers contain absolute paths.

Start the backend in one terminal:

```bash
cd /Users/ashurastogi/Desktop/Cloud_Security
.venv-phase7d/bin/python -B -m uvicorn main:app --host 127.0.0.1 --port 8000 --workers 1 --no-proxy-headers --no-access-log --no-server-header --log-config logging_config.json
```

Start the frontend in a second terminal:

```bash
cd /Users/ashurastogi/Desktop/Cloud_Security
env -u VITE_API_BASE_URL PATH="$HOME/.local/share/cloud-security-phase7c/nvm/versions/node/v24.23.0/bin:$PATH" npm --prefix frontend run dev -- --host 127.0.0.1 --port 5173 --strictPort
```

Open `http://127.0.0.1:5173`. Development uses the Vite `/api` proxy to port 8000.
Health is at `http://127.0.0.1:8000/api/health`. These commands need no shell startup,
Homebrew or global runtime changes. Keep one backend worker. Unknown-client and
endpoint quotas remain enforced; wait at least 30 seconds between PDF requests.

Migration verification commands (run from the project root):

```bash
.venv-phase7d/bin/python -B -m pip check
.venv-phase7d/bin/python -B -m unittest discover -s tests -v
env PATH="$HOME/.local/share/cloud-security-phase7c/nvm/versions/node/v24.23.0/bin:$PATH" node --test frontend/tests/security-policy.test.mjs
env PATH="$HOME/.local/share/cloud-security-phase7c/nvm/versions/node/v24.23.0/bin:$PATH" VITE_API_BASE_URL=https://backend.example.test npm --prefix frontend run build
```

The HTTPS origin above is a build-validation placeholder, not a running backend.
Use the development command for local browser checks. A deployable build requires
its actual approved HTTPS backend origin.

Phase 7D is complete within its approved local migration scope. On 2026-12-03,
the project owner confirmed that all seven manual browser verification categories
passed. This records owner-performed verification, not automated browser testing;
the confirmation did not include separate category logs or screenshots.

Previously completed automated migration verification remains the supporting
evidence: 166 backend tests and 15 frontend security tests passed with no failures,
errors or skips; TypeScript checking and the production build passed. Complete
Python audits covered all 28 application and 29 auditor packages with zero findings,
and the complete npm audit reported zero vulnerabilities. The application inventory
matched Phase 7C, with pip 26.3 and setuptools absent. Integrity checks confirmed
preservation of the original environments, rollback backups, private runtimes,
application source, tests, dependency manifests, lockfile, CI and global settings.
No tests, audits or installations were repeated for this documentation-only closure.
The existing Starlette/httpx deprecation, Vite bundle-size and npm install-script
notices remain documented in the saved migration logs.

The native-library and bootstrap-tooling limitations documented in Phase 7C remain.
Package audit success does not establish that native libraries or runtimes are free
of vulnerabilities. The original rollback environment retains its original risks.
No runtime rebuilds, Homebrew upgrades, global switches or deployment are part of
this migration; production client-IP trust remains separate work. Hosted CI was
subsequently confirmed by the owner in the record above.

#### Phase 7D rollback

Stop only the backend/frontend processes started in the terminals above with
Ctrl-C. Keep all verification records and the replacement environment. To restore
the frontend, run each command only if the preceding command succeeds:

```bash
cd /Users/ashurastogi/Desktop/Cloud_Security
test ! -e .phase7d-backup/node_modules-phase7d && mv frontend/node_modules .phase7d-backup/node_modules-phase7d
test ! -e frontend/node_modules && mv .phase7d-backup/node_modules frontend/node_modules
test ! -e .phase7d-backup/dist-phase7d && mv frontend/dist .phase7d-backup/dist-phase7d
test ! -e frontend/dist && mv .phase7d-backup/dist frontend/dist
```

Use `.venv/bin/python` in place of `.venv-phase7d/bin/python` to run the preserved
backend. The frontend can still use the explicitly selected private Node command;
no global Node selection was changed. If a destination already exists, stop and
inspect it instead of overwriting it. For an interrupted install with a missing
replacement directory, skip only its move after confirming it is absent. Restore
the corresponding original backup into the empty destination.

For documentation rollback, compare `README.md` and `.gitignore` against their
saved pre-migration copies in `.phase7d-backup/before/` and reverse only Phase 7D
changes. Keep the ignore entries while the replacement and backup directories
remain. Never reset the working tree: it contains earlier uncommitted work.
