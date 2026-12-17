# WolfEye

WolfEye is a Flask-based threat-intelligence and response platform for
application traffic and network-flow metadata. It combines indicator
ingestion, enrichment, analysis, analyst review, and deterministic enforcement.

**Safety model:** model predictions are evidence and cannot block traffic.
Eligible, fresh threat-intelligence evidence scoring at or above
`AUTO_BLOCK_MIN_SCORE` (default `0.75`) can create an audited block for
supported IP, domain, and URL indicators (one-hour default TTL). A high score
without eligible intel, such as a public packet-analysis IP, goes to analyst
review instead. Lower alert-eligible scores also go to review with enrichment
details. The risk score is a heuristic, not a calibrated probability.
Allowlist entries take precedence; non-public IPs and indicators unsupported
by the HTTP gateway are not auto-blocked.

## What it provides

- A Flask web console and JSON API for indicators, alerts, detections,
  investigations, policy, and operations.
- Threat-feed ingestion from URLhaus, ThreatFox, MalwareBazaar, and Feodo
  Tracker, with IOC normalization, deduplication, and provider sync history.
- Optional VirusTotal, AbuseIPDB, Shodan, MISP, and OpenCTI integrations.
- A database-backed job queue with idempotency, bounded retries, stale-job
  recovery, and worker heartbeats.
- Separate web, worker, scheduler, and inline node processes.
- Versioned enforcement snapshots with checksums, node authentication,
  acknowledgements, rollback, and emergency disable.
- Optional metadata-only packet capture and a backend inference interface for
  the existing CNN-LSTM model.

## Architecture

```text
Analyst ──browser session + CSRF──> Flask web/API ──routes / services────────────┐
                                     │  GET /api/detections                      │
Host agent ──agent token───────────>│  POST /api/detections/analyze             │
                                     │  POST /api/observations                    │
                                     │                                            ▼
                                     │                                  SQL persistence
                                     │                             SQLAlchemy + Alembic
                                     │                    SQLite (development) / PostgreSQL
                                     │                              ├─ users, audit records
                                     │                              ├─ IOCs, enrichments
                                     │                              ├─ alerts, review items
                                     │                              ├─ block/allow entries
                                     │                              ├─ policy snapshots, nodes
                                     │                              ├─ jobs, heartbeats
                                     │                              ├─ flows, detections
                                     │                              ├─ inference outcomes
                                     │                              └─ provider sync history
                                     │
                                     ├─ policy service ──builds snapshots from database
                                     │        ▲                            │
                                     │        └── review block / rollback ─┘
                                     │                                     │ snapshot API
                                     │                                     ▼
Clients ──> Inline node process (one worker) <──policy sync loop
              │   sync loop replaces local in-memory snapshot
              │   middleware evaluates snapshot; no DB query per request
              ├──> core/ library: events · lists · rate · redaction
              │                    inline decisions; memory only
              ▼
        Protected application

Worker provider adapters ──> ProviderClient ──> feeds / reputation / MISP / OpenCTI
                                       │
                                       └── retries + rate pacing
Scheduler (enqueue only) ──> durable jobs ──> Worker process
                                             ingestion · enrichment · scoring
                                             alerting · provider sync · inference
                                             heartbeat · job recovery

Optional packet capture / metadata ──> flow analysis ──> detection persistence
                                               │
                                               ▼
                                    FLOW_FEATURES_PARITY_VALIDATED
                                               + FLOW_MODEL_MODE gate
                                               ├─ failed/skipped check → persist outcome
                                               │                         and reason
                                               └─ parity true + shadow/advisory
                                                          │
                                                          ▼
                                                  inference worker
                                                    ├─ shadow → persist only
                                                    └─ advisory finding
                                                       → review item (eligible alert)
```

The web process serves the analyst UI and APIs; browser mutations require a
session and CSRF token. Host agents submit observations to
`POST /api/observations` with an agent token. The dedicated `node` process is
the inline data plane and runs one worker: its sync loop pulls checksummed
snapshots from the policy service, replaces its in-memory enforcement lists,
and acknowledges the version. Local nodes poll the database-backed snapshot.
The middleware evaluates each request against
that in-memory snapshot; it never queries the database. The policy service
builds snapshots from persisted policy records. Policy changes reach local
nodes through local polling and remote nodes through their control-plane polling.
Allowed requests handled in `gateway` mode are forwarded to configured
`UPSTREAM_URLS` targets in round-robin order; blocked requests are rejected
before forwarding. The gateway preserves the request path and query, streams
the upstream response, and returns `502` when the upstream cannot be reached.
WebSocket upgrades are not supported. `middleware` and `host` modes continue
to pass allowed requests to the wrapped WSGI application instead of proxying.

The worker claims durable jobs, refreshes its lock while running, records a
heartbeat, and recovers stale claims at startup. The scheduler only enqueues
periodic work and must run as one process. Feed, reputation, MISP, and OpenCTI
HTTP calls all use `ProviderClient` for bounded retries, `Retry-After`
handling, provider-scoped request pacing, and GET caching. The database is
managed with SQLAlchemy and Flask-Migrate/Alembic; it stores users, IOCs,
enrichments, alerts, review items, block and allow entries, policy snapshots,
nodes, jobs and heartbeats, flow records, detections, inference outcomes,
model registry entries, and provider sync history.

**Background processing** includes the single-worker node data plane and policy
sync loop, the durable-job worker, and the periodic scheduler. Alert-eligible
IOC scores below the auto-block threshold create or update an open review item
with enrichment details. Only eligible high-confidence non-benign advisory
findings associated with an alert enter the review queue; shadow findings are
persisted without review.

## Requirements

- Python 3.11–3.14.
- `pip`.
- PostgreSQL for a production deployment.
- Elevated OS privileges and Npcap/BPF support only when packet capture is
  enabled.

## Quick start

### Install

From the repository root, create and activate a virtual environment.

**Windows PowerShell**

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
Copy-Item .env.example .env
```

**Linux or macOS**

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
cp .env.example .env
```

The development configuration uses SQLite and seeds local demonstration
accounts. The example credentials in `.env.example` are for local development
only; replace them before exposing the service. Production mode does not create
the schema or seed accounts.

### Run the development services

Start each process in its own terminal:

```powershell
python scripts/run.py backend
python scripts/run.py worker
python scripts/run.py scheduler
```

The web console is available at <http://127.0.0.1:5000/login>. The launcher
defaults to the development app. `python scripts/run.py` without a service name
starts the web service.

The Flask CLI loads `.env` when launching the backend. The worker and scheduler
are regular Python processes; make sure your shell or service manager supplies
the same database URL and provider settings to all three processes.

### Production deployment

Production mode requires a PostgreSQL `DATABASE_URL` and a random
`SECRET_KEY` of at least 32 characters. Configure secrets in the deployment
platform rather than committing them to the repository. Production disables
automatic schema creation and demo-user seeding.

Apply migrations before starting the services:

```bash
flask --app "scripts.web:create_app('production')" db upgrade
```

Create the first account from an environment already configured for production:

```powershell
$env:FLASK_ENV = "production"
python -m scripts.create_user --username admin --role admin
```

The account-creation command prompts for a password and requires at least 12
characters; it does not accept a password as a command-line argument.

Run the web, node, worker, and scheduler as separate managed processes. The
included `Procfile` defines `web`, `node`, `worker`, `scheduler`, and migration
`release` commands. The node process is intentionally single-worker because
its enforcement snapshot and rate counters are process-local. The web process
can scale independently; if more than one web worker is configured, use shared
rate-limit storage. The production configuration requires background services
to be healthy.

## Accounts and permissions

Three roles are supported:

| Role | Access |
|---|---|
| `readonly` | Read application data |
| `analyst` | Investigate indicators and alerts; use analyst-authorized actions |
| `admin` | Administrative configuration, account, integration, and node actions |

Development seeds a read-only demo account, an analyst account, and an admin
account using the values in `.env.example` or the corresponding environment
variables. Production seeds none; use `scripts.create_user` to create accounts.
Do not use the development credentials in a deployed environment.

Browser sessions use CSRF protection for state-changing requests. Browser API
clients must send the token rendered on `/login` in the `X-CSRFToken` header.
Registered data-plane nodes authenticate with `X-WolfEye-Node` and
`X-WolfEye-Node-Token`; node tokens are displayed only when issued or rotated.

## Configuration

Copy `.env.example` to `.env` for local development. The example file documents
all supported settings. Common options:

| Variable | Purpose | Default |
|---|---|---|
| `FLASK_ENV` | `development` or `production` app configuration | `development` |
| `SECRET_KEY` | Flask session and CSRF signing key | Development placeholder |
| `DATABASE_URL` | PostgreSQL connection in production; optional SQLite override in development | Local SQLite |
| `WEB_WORKERS` | Number of web workers | `1` |
| `RATELIMIT_STORAGE_URI` | Rate-limit storage; configure shared storage for multiple workers | `memory://` |
| `CORS_ORIGINS` | Allowed cross-origin browser origins | Empty |
| `NODE_MODE` | Inline request handling: `gateway` reverse-proxies allowed requests; `middleware` and `host` pass them to the wrapped WSGI app | `gateway` |
| `INLINE_ENABLED` | Enable inline decisions for direct app-factory deployments; Procfile web/worker/scheduler processes disable it and the node process enables it | `false` |
| `UPSTREAM_URLS` | Comma-separated HTTP(S) upstream base URLs used round-robin in gateway mode | `http://127.0.0.1:5000` |
| `UPSTREAM_TIMEOUT_SECONDS` | Timeout for each gateway upstream request | `30` |
| `BLOCKING_ENABLED` | Permit configured deterministic blocks | `true` |
| `AUTO_BLOCK_MIN_SCORE` | Fresh threat-intelligence score threshold for auto-blocking; eligible evidence is required in addition to meeting this threshold | `0.75` |
| `AUTO_BLOCK_TTL_SECONDS` | Expiration time for an automated threat-intel block | `3600` |
| `DRY_RUN` | Record would-block decisions without rejecting traffic | `false` |
| `RATE_LIMIT_REQUESTS` | Request threshold per source and time window | `100` |
| `RATE_LIMIT_CONNECTIONS` | Connection threshold per source and time window | `50` |
| `RATE_WINDOW_SECONDS` | Sliding-window duration | `10` |
| `OWN_NETWORKS` | Networks excluded from rate enforcement | Loopback and private ranges |
| `PROTECTED_NETWORKS` | Additional source networks excluded from automated blocks | Empty |
| `CONTROL_PLANE_URL` | Control-plane URL used by an inline node | Empty |
| `NODE_TOKEN` | Registered node credential | Empty |
| `CAPTURE_ENABLED` | Enable optional packet capture | `false` |
| `CAPTURE_INTERFACE` | Interface to capture from | Empty |
| `CAPTURE_FILTER` | Optional BPF capture filter | Empty |
| `FLOW_MODEL_MODE` | `shadow` or `advisory` model handling | `shadow` |
| `FLOW_FEATURES_PARITY_VALIDATED` | Operator attestation after feature-parity validation | `false` |
| `INGESTION_INTERVAL_MINUTES` | Feed-ingestion scheduling interval | `60` |
| `WORKER_POLL_SECONDS` | Worker idle polling interval | `1` |
| `JOB_STALE_SECONDS` | Job-lock recovery threshold | `300` |

Threat-intelligence and sharing integrations are optional. Set only the
credentials needed by the deployment: `VIRUSTOTAL_API_KEY`,
`ABUSEIPDB_API_KEY`, `SHODAN_API_KEY`, `THREATFOX_API_KEY`, `MISP_URL`,
`MISP_KEY`, `OPENCTI_URL`, and `OPENCTI_TOKEN`. Secrets are not returned by the
API. Never commit `.env` or credential-bearing configuration.

The IOC inventory's **Live lookup** action queues an uncached lookup for an
indicator using configured VirusTotal, AbuseIPDB, and Shodan credentials. The
background worker records provider sync results, refreshes the IOC risk score,
and runs alert/review/block handling. Provider values are retained when a
lookup fails or returns no record, but retained values alone do not count as
fresh evidence for automatic blocking. Auto-blocking uses supported provider
evidence updated within the last 24 hours, along with recent curated-feed
evidence; stale data remains visible in enrichment and review reports. Public
feed ingestion from URLhaus,
ThreatFox, MalwareBazaar, and Feodo Tracker remains scheduled and does not
require those reputation API credentials. Provider outages are recorded and do
not erase previously stored provider data.

The `web` Procfile process always disables inline enforcement. The dedicated
`node` process enables the inline middleware and starts policy synchronization
in that process, independently of the web worker count. A remote node must set
both `CONTROL_PLANE_URL` and `NODE_TOKEN`; it starts with an empty in-memory
snapshot and loads validated versions from the control-plane policy API. A
local node without a control-plane URL initializes its first snapshot from the
database at startup and polls for new database-backed snapshots.

## Enforcement behavior

| Signal | Behavior |
|---|---|
| Active blocklist match | Block, unless dry-run or blocking is disabled |
| Rate-limit violation | Apply the configured deterministic response |
| Allowlist match | Exempt the matching indicator from enforcement |
| Fresh threat-intelligence score at or above `AUTO_BLOCK_MIN_SCORE` | Auto-block eligible supported IP, domain, or URL indicators for the configured TTL; indicators without eligible evidence, including packet-analysis-only IPs, go to analyst review |
| Alert-eligible IOC score below the auto-block threshold | Record enrichment evidence and send it for analyst review |
| Advisory model result | Record evidence and send it for analyst review |
| Shadow model result | Log the result; do not block |
| No match | Allow |

`DRY_RUN=true` records would-block outcomes without rejecting traffic.
Protected networks are excluded from automated blocking. Review allowlist and
blocklist entries, expiry, and node synchronization before enabling
enforcement in a production path.

### Enforcement truth table

| Signal or state | Decision | Traffic | Event/review behavior |
|---|---|---|---|
| Active allowlist match | Allow; allowlist takes precedence over matching blocklist entries | Pass | No block event or review from the allowlist match |
| Active blocklist match | Block, or `dry_run_blocked` in dry-run mode | Reject unless dry-run or blocking is disabled | The result is exposed as `dry_run_blocked` for dry-run traffic |
| Rate limit exceeded | Block, or `dry_run_blocked` in dry-run mode | Reject unless dry-run or blocking is disabled | Rate counters update locally |
| Protected network | Exclude from blocklist and rate enforcement | Pass | No automated block |
| `BLOCKING_ENABLED=false` | Allow deterministic block and rate signals | Pass | No block; threat and advisory signals still follow review behavior |
| Fresh threat-intelligence score at or above auto-block threshold | Auto-block only eligible supported indicators; alert-eligible indicators without eligible intel (including packet-analysis-only public IPs) go to review | Reject only when an active block match is enforced; auto-block exceptions and review-only outcomes pass | Audited, expiring policy block only for eligible threat-intelligence indicators |
| Alert-eligible IOC score below auto-block threshold | Review | Pass | Evidence and enrichment details appear in analyst review |
| Shadow model result | Allowed/logged | Pass | No review and no block |
| Advisory model result | Review | Pass | Evidence and analyst review only |
| No signal | Allow | Pass | No block |

WolfEye's inline adapter is an HTTP application gateway/middleware, not a
general-purpose VPN or host firewall. It can enforce policy only on traffic
routed through an enabled WolfEye gateway or a compatible enrolled node.
Protecting arbitrary applications, databases, servers, or devices requires
deploying/routing them through that enforcement point or building a
platform-specific host/network agent; the Flask service alone cannot inspect
or block traffic on unrelated machines.

## CNN-LSTM and packet capture

The existing CNN-LSTM was trained on CICIDS2017 and expects one ordered
52-feature vector with an input shape of `(1, 52, 1)`. The schema is also stored
in [`preprocessing_info.json`](ml/outputs/preprocessing_info.json):

```text
01 Destination Port
02 Flow Duration
03 Total Fwd Packets
04 Total Length of Fwd Packets
05 Fwd Packet Length Max
06 Fwd Packet Length Min
07 Fwd Packet Length Mean
08 Fwd Packet Length Std
09 Bwd Packet Length Max
10 Bwd Packet Length Min
11 Bwd Packet Length Mean
12 Bwd Packet Length Std
13 Flow Bytes/s
14 Flow Packets/s
15 Flow IAT Mean
16 Flow IAT Std
17 Flow IAT Max
18 Flow IAT Min
19 Fwd IAT Total
20 Fwd IAT Mean
21 Fwd IAT Std
22 Fwd IAT Max
23 Fwd IAT Min
24 Bwd IAT Total
25 Bwd IAT Mean
26 Bwd IAT Std
27 Bwd IAT Max
28 Bwd IAT Min
29 Fwd Header Length
30 Bwd Header Length
31 Fwd Packets/s
32 Bwd Packets/s
33 Min Packet Length
34 Max Packet Length
35 Packet Length Mean
36 Packet Length Std
37 Packet Length Variance
38 FIN Flag Count
39 PSH Flag Count
40 ACK Flag Count
41 Average Packet Size
42 Subflow Fwd Bytes
43 Init_Win_bytes_forward
44 Init_Win_bytes_backward
45 act_data_pkt_fwd
46 min_seg_size_forward
47 Active Mean
48 Active Max
49 Active Min
50 Idle Mean
51 Idle Max
52 Idle Min
```

Inference validates feature names, order, numeric and finite values, schema
version, and model artifacts. Outcomes—including skips and failures—are stored
with model-version metadata. Missing inputs are not silently replaced with
zeros.

**Live feature parity has not been validated.** The experimental packet
accumulator has not been demonstrated to match CICIDS2017 extraction semantics
for flow direction, active/idle periods, and units. Therefore,
`FLOW_FEATURES_PARITY_VALIDATED=false` by default; live inference is skipped
with an explicit reason until a separate dataset-based validation is completed.
The detection route persists the detection, then queues inference only when
parity is validated and `FLOW_MODEL_MODE` is `shadow` or `advisory`; otherwise
it records a skipped inference outcome and reason. Model output remains
advisory and cannot authorize a block. In advisory mode, a non-benign result
above `FLOW_ALERT_CONFIDENCE` adds model evidence to the open review item for
its associated alert. Shadow results are persisted without entering review.

Packet capture is opt-in and requires appropriate OS permissions. For encrypted
pass-through traffic, visibility is generally limited to network and flow
metadata; URLs are available only where TLS is terminated. WolfEye does not
persist packet payloads in the metadata-only capture path.

## Web console and API

Open `/login` after starting the web service. The console includes the
dashboard, IOC inventory, alerts, packet detections, reports, threat map, and
an Operations page for health, review, enforcement, model status, integrations,
node sync, and recent audit history.

The API is session-authenticated unless an endpoint explicitly documents node
authentication. Main endpoints:

| Method | Endpoint | Purpose |
|---|---|---|
| `POST` | `/api/auth/login` | Start a session |
| `POST` | `/api/auth/logout` | End a session |
| `GET` | `/api/auth/me` | Read the current user |
| `GET` | `/api/system/ping` | Liveness probe |
| `GET` | `/api/system/health` | Database, workers, scheduler, and model status |
| `GET` | `/api/system/audit` | Read recent audit events |
| `GET` | `/api/iocs` | Search and list indicators |
| `GET` | `/api/iocs/<id>` | Read indicator details |
| `POST` | `/api/iocs/<id>/enrich` | Queue an uncached live provider lookup (analyst+) |
| `GET` | `/api/iocs/enrichment-jobs/<job_id>` | Read live lookup status (analyst+) |
| `GET` | `/api/iocs/<id>/audit` | Read indicator history |
| `GET` | `/api/iocs/export` | Export indicators |
| `GET` | `/api/alerts` | List alerts |
| `GET` | `/api/alerts/<id>` | Read alert details |
| `POST` | `/api/alerts/<id>/resolve` | Resolve an alert |
| `GET` | `/api/review` | List expert-review items |
| `POST` | `/api/review/<id>/block` | Apply an analyst block decision |
| `POST` | `/api/review/<id>/clear` | Clear a review item |
| `POST` | `/api/detections/analyze` | Analyze flow or packet metadata |
| `GET` | `/api/detections` | List recent detections |
| `GET` | `/api/detections/inference` | Read persisted inference outcomes |
| `GET` | `/api/enforcement/lists` | Read the active policy snapshot |
| `GET` | `/api/enforcement/nodes` | Read node synchronization status |
| `POST` | `/api/enforcement/nodes` | Register a node (admin) |
| `POST` | `/api/enforcement/blocks` | Add a blocklist entry |
| `POST` | `/api/enforcement/allows` | Add an allowlist entry |
| `POST` | `/api/enforcement/policy/ack` | Acknowledge a policy (node token) |
| `POST` | `/api/enforcement/policy/failure` | Report a sync failure (node token) |
| `POST` | `/api/enforcement/policy/emergency-disable` | Disable deterministic enforcement |
| `POST` | `/api/enforcement/policy/rollback/<version>` | Create a rollback version |
| `GET` | `/api/integrations/sync-history` | Read integration sync history |
| `POST` | `/api/integrations/misp/pull` | Queue MISP synchronization (admin) |
| `POST` | `/api/integrations/opencti/pull` | Queue OpenCTI synchronization (admin) |
| `POST` | `/api/observations` | Submit metadata-only observations |

Packet-analysis requests accept metadata such as addresses, ports, protocol,
packet and byte counts, duration, and TCP flags. Packet payloads are outside the
API contract. Read-only health, node, and sync-history endpoints are available
to analysts; administrative mutations remain role-protected.

## Database, migrations, and recovery

Development defaults to SQLite. Production requires PostgreSQL and uses the
`psycopg` driver. Schema changes are managed with Flask-Migrate/Alembic; do not
rely on automatic table creation in production.

For PostgreSQL backups, configure `PGSERVICE` with approved connection settings
and credentials kept outside the repository. Store encrypted backups separately
from the database and establish retention and recovery objectives:

```bash
pg_dump --format=custom --no-owner --file=wolfeye.dump wolfeye
```

Test restoration in an isolated database:

```bash
createdb wolfeye_restore_test
pg_restore --no-owner --dbname=wolfeye_restore_test wolfeye.dump
```

Point `DATABASE_URL` at `wolfeye_restore_test`, then run
`flask --app "app:create_app('production')" db upgrade` and the application
health checks. Compare important record counts against the restored database.
Do not use a destructive restore option against a live database as a routine
recovery step. Backups and restore tests must be configured and run by the
deployment operator; this repository does not schedule or store production
backups.

## Development and tests

Run the full unittest suite:

```powershell
py -3 -m unittest discover -s tests -v
```

Compile the Python sources:

```powershell
py -3 -m compileall -q app core ml scripts tests
```

For a new or legacy database, disable automatic schema creation before running
Alembic so the migration path—not `db.create_all()`—owns the schema:

```powershell
$env:AUTO_CREATE_SCHEMA = "false"
flask --app "app:create_app('development')" db upgrade
flask --app "app:create_app('development')" db check
```

Keep test and validation databases separate from any local development database.
The test configuration uses in-memory SQLite.

## Troubleshooting

- **Production app refuses to start:** check that `SECRET_KEY` is a random
  value of at least 32 characters and `DATABASE_URL` points to PostgreSQL.
- **Database tables are missing:** run `flask db upgrade` with the correct app
  configuration and environment variables before starting production services.
- **Jobs remain pending:** verify that the worker is running and using the same
  database as the web and scheduler processes.
- **Node sync is stale:** check the node name/token, control-plane URL, policy
  version, and `/api/system/health` output.
- **Capture cannot start:** verify interface names and OS capture permissions;
  leave capture disabled if its privilege requirements are not understood.
- **Inference is skipped:** inspect `/api/detections/inference`; parity is
  intentionally disabled until the live feature pipeline is validated.

## Project layout

```text
app/
  models/        SQLAlchemy persistence models (including runtime outcomes)
  routes/        Flask API and browser routes
  services/      policy, inference, jobs, providers, alerting, playbooks, reports
  ml/            IOC scoring adapter
  templates/     Jinja2 web console
  static/        JavaScript and CSS
core/            shared event, list, rate, and inline-policy logic
ml/cnn_lstm/     CNN-LSTM model and inference_model adapter
migrations/      Alembic migration history
scripts/         web launcher, worker, scheduler, and account creation
tests/           unittest coverage
```
