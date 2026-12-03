# IP Threat Enrichment Tool

A REST API for **defensive (blue-team) security triage**. Give it suspicious IP addresses, typed in or
pulled straight out of a server log, and it:

1. **validates** each one (only public, routable IPs are accepted),
2. **enriches** it with threat intelligence from [AbuseIPDB](https://www.abuseipdb.com/) (abuse confidence,
   report history, ISP, country, Tor status, ...),
3. calculates an **explainable 0-100 risk score** with a tier (Low / Medium / High / Critical) and
   plain-English reasons, and
4. stores everything in a **watchlist** that an analyst can filter, sort, annotate and track
   (new → investigating → blocked / cleared).

**No account or internet needed to try it.** Without an AbuseIPDB API key, the app runs in **demo mode** on
realistic sample data.

Built with Python 3.11+, FastAPI, Pydantic, SQLAlchemy, SQLite, httpx and pytest.

---

## Contents

1. [What it does and why](#1-what-it-does-and-why)
2. [Features](#2-features)
3. [Project structure](#3-project-structure)
4. [Requirements](#4-requirements)
5. [Setup and run (demo mode)](#5-setup-and-run-demo-mode)
6. [Optional: live mode with a real AbuseIPDB key](#6-optional-live-mode-with-a-real-abuseipdb-key)
7. [Running with Docker](#7-running-with-docker)
8. [API reference with example requests](#8-api-reference-with-example-requests)
9. [How the risk score works](#9-how-the-risk-score-works)
10. [Security decisions](#10-security-decisions)
11. [Running the tests](#11-running-the-tests)
12. [Known limitations and future improvements](#12-known-limitations-and-future-improvements)

---

## 1. What it does and why

Every internet-facing server is hit constantly by scanners, brute-force bots and exploit attempts, and
its logs (`/var/log/auth.log`, web server access logs, firewall logs) fill up with IP addresses. A
security analyst has to answer: **which of these IPs actually matter?**

Checking IPs one at a time against a reputation site is slow. This tool automates that triage step:

- Upload an `auth.log` and get back every public IP in it, each one scored and ranked.
- Focus on the **Critical** and **High** ones first. Each has a short explanation, e.g. *"Reported by 412
  distinct users"*, *"Last reported less than a day ago"*, *"Tor exit node"*.
- Track what you did about each one (`investigating`, `blocked`, `cleared`) with notes and tags.

It is a *defensive* tool: it only reads public threat-intelligence data and helps humans decide what to
block or investigate.

## 2. Features

- **Full REST API** with GET, POST, PUT, PATCH and DELETE endpoints, with interactive Swagger docs at `/docs`.
- **AbuseIPDB v2 integration** (`/check` endpoint) through `httpx`.
- **Demo mode** turns on automatically when no API key is set: realistic offline sample data for low,
  medium, high and critical IPs and a Tor exit node. The active mode is logged at startup and shown at
  `/health`.
- **Caching**: an IP checked in the last 24 hours (configurable) is not looked up again, which saves the
  free tier's ~1,000 lookups/day.
- **Rate-limit handling**: AbuseIPDB `HTTP 429` responses give a clear error, and the client backs off for
  the `Retry-After` period instead of making more calls.
- **Explainable risk scoring**: weights are kept in one config spot and every factor is explained in
  `risk_reasons`.
- **Bulk add** and **log-file import** (IPv4 and IPv6 are extracted from any text log).
- **Filtering, sorting and pagination** on the watchlist, plus a `/stats` summary endpoint.
- **Security-minded design**: strict input validation, size limits, no stack traces in responses, the
  secret API key is never logged (see [section 10](#10-security-decisions)).
- **170 automated tests** (pytest) that run with no API key and no internet.
- **Docker** and **docker compose** support.
- **Web dashboard** at `/dashboard`: the watchlist as a table color-coded by risk tier, with filters, an
  "add IP" box, log upload, status changes, refresh and delete.

## 3. Project structure

```
ip-threat-enrichment/
├── app/                      # The application (a Python package)
│   ├── main.py               # Creates the FastAPI app: routers, error handlers, startup logging
│   ├── config.py             # All settings (read from .env) + the RISK SCORING WEIGHTS
│   ├── database.py           # SQLAlchemy engine/session setup (SQLite by default)
│   ├── models.py             # Database tables: WatchlistEntry, EnrichmentCache
│   ├── schemas.py            # Pydantic request/response models (input validation lives here)
│   ├── validation.py         # IP address validation: public IPs only, with clear reasons
│   ├── risk.py               # The risk-scoring function (documented, no black box)
│   ├── log_parser.py         # Extracts IPv4/IPv6 addresses from log files
│   ├── errors.py             # Consistent JSON error format; hides internal errors
│   ├── middleware.py         # Request body size limit
│   ├── routers/              # HTTP endpoints, one file per area
│   │   ├── ips.py            #   /ips CRUD, /ips/bulk, /ips/{id}/refresh
│   │   ├── imports.py        #   /import/log
│   │   ├── stats.py          #   /stats
│   │   ├── health.py         #   /health
│   │   └── dashboard.py      #   /dashboard page (and / redirects to it)
│   ├── services/             # Business logic, kept separate from HTTP code
│   │   ├── abuseipdb.py      #   Live AbuseIPDB client (429 back-off) and offline demo client
│   │   ├── enrichment.py     #   Cache lookup → AbuseIPDB → risk score → update entry
│   │   └── watchlist.py      #   Add one / add many IPs (shared by POST, bulk and import)
│   ├── fixtures/             # Demo-mode sample AbuseIPDB responses (JSON) + README
│   ├── templates/            # dashboard.html (Jinja2 template)
│   └── static/               # dashboard.js and dashboard.css
├── tests/                    # pytest suite (unit tests + API tests), conftest.py has the fixtures
├── samples/                  # Example auth.log and access.log for trying the log import
├── .env.example              # Template for your .env (copy it; never commit .env)
├── requirements.txt          # Pinned Python dependencies
├── pyproject.toml            # Project metadata and pytest settings
├── Dockerfile                # Container image (runs as a non-root user)
└── docker-compose.yml        # One-command run with a persistent database volume
```

**How a request flows:** `routers/` receives the HTTP request → `schemas.py` validates it →
`services/watchlist.py` → `services/enrichment.py` checks the `EnrichmentCache` table, and only on a miss
calls `services/abuseipdb.py` → `risk.py` scores the result → the entry is saved via `models.py`.

## 4. Requirements

- **Python 3.11 or newer** ([download](https://www.python.org/downloads/)). Check with `python --version`
  (Windows) or `python3 --version` (Mac/Linux).
- **Git**, to clone the repository.
- *Optional:* **Docker Desktop** (or Docker Engine with the Compose plugin v2.24+), to run in a container.
- *Optional:* a free **AbuseIPDB account**, only for live mode.

No database server is needed: SQLite stores everything in one file (`ip_threat.db`), which is created
automatically.

## 5. Setup and run (demo mode)

Demo mode needs no API key and no internet. Follow the commands for your operating system.

### Windows (PowerShell)

```powershell
# 1. Clone the project and go into it
git clone https://github.com/ethanjshaw-alt/ip-threat-enrichment.git ip-threat-enrichment
cd ip-threat-enrichment

# 2. Create a virtual environment
python -m venv .venv

# 3. Activate it
.venv\Scripts\Activate.ps1
#    If PowerShell says "running scripts is disabled", run this once, then activate again:
#    Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
#    (In the old cmd.exe prompt, use:  .venv\Scripts\activate.bat)

# 4. Install the dependencies
pip install -r requirements.txt

# 5. Start the server
uvicorn app.main:app --reload
```

### Mac / Linux (Terminal)

```bash
# 1. Clone the project and go into it
git clone https://github.com/ethanjshaw-alt/ip-threat-enrichment.git ip-threat-enrichment
cd ip-threat-enrichment

# 2. Create and activate a virtual environment
python3 -m venv .venv
source .venv/bin/activate

# 3. Install the dependencies
pip install -r requirements.txt

# 4. Start the server
uvicorn app.main:app --reload
```

### Check that it works

The console shows a line like this, which confirms demo mode:

```
WARNING  app: DEMO MODE: no ABUSEIPDB_API_KEY set - using offline sample responses (app/fixtures).
INFO:     Uvicorn running on http://127.0.0.1:8000 (Press CTRL+C to quit)
```

Then open in your browser:

| URL | What it is |
|---|---|
| <http://127.0.0.1:8000/dashboard> | **Dashboard**: the watchlist in a web page (also opened by <http://127.0.0.1:8000/>) |
| <http://127.0.0.1:8000/docs> | **Swagger UI**: interactive docs where you can try every endpoint ("Try it out") |
| <http://127.0.0.1:8000/redoc> | Alternative read-only API docs |
| <http://127.0.0.1:8000/health> | Health check, shows `"mode": "demo"` |

**Quick demo in the dashboard:** open `/dashboard`, choose `samples/auth.log` under *Import log file*,
click *Import*, then click any row to see why it got its score.

**Quick demo in Swagger UI:** expand `POST /import/log` → *Try it out* → choose the file
`samples/auth.log` → *Execute*. Then try `GET /ips` and `GET /stats`.

**Demo IPs** with hand-made sample data (any other public IP gets generated, deterministic sample data):

| IP | Demo profile | Expected tier |
|---|---|---|
| `8.8.8.8` | Whitelisted, no reports | Low |
| `45.33.32.156` | A few old port-scan reports | Medium |
| `45.155.205.233` | Many recent SSH brute-force reports | High |
| `193.32.162.157` | Heavily reported, reported today | Critical |
| `185.220.101.1` | Tor exit node | Critical |

> The demo data is **made up** for demonstration and does not describe the real reputation of these addresses.

Press `Ctrl+C` to stop the server. To start fresh, stop the server and delete `ip_threat.db`.

## 6. Optional: live mode with a real AbuseIPDB key

1. Create a free account at <https://www.abuseipdb.com/register> and verify your email.
2. Go to **Account → API** (<https://www.abuseipdb.com/account/api>) and click **Create Key**.
3. Create your `.env` file from the template:
   - Windows: `copy .env.example .env`
   - Mac/Linux: `cp .env.example .env`
4. Open `.env` in a text editor and paste your key:
   ```
   ABUSEIPDB_API_KEY=your-key-here
   ```
5. Restart the server. The console now says `LIVE MODE: enrichment calls go to https://api.abuseipdb.com/api/v2`
   and `/health` shows `"mode": "live"`.

`.env` is listed in `.gitignore`, so your key is never committed. To go back to demo mode, empty the
`ABUSEIPDB_API_KEY=` line or delete `.env`.

Other settings you can change in `.env` (all optional; defaults shown):

| Setting | Default | Meaning |
|---|---|---|
| `CACHE_TTL_HOURS` | `24` | Re-use an AbuseIPDB result for this many hours |
| `MAX_AGE_IN_DAYS` | `90` | How far back AbuseIPDB looks for reports (1-365) |
| `DATABASE_URL` | `sqlite:///./ip_threat.db` | Database location |
| `MAX_BULK_IPS` | `100` | Max IPs per `POST /ips/bulk` request |
| `MAX_UPLOAD_BYTES` | `1048576` (1 MiB) | Max log-file size for `POST /import/log` |
| `MAX_IPS_PER_IMPORT` | `500` | Max public IPs enriched from one log file |
| `LOG_LEVEL` | `INFO` | `DEBUG`, `INFO`, `WARNING` or `ERROR` |

## 7. Running with Docker

With Docker Desktop running, from the project folder:

```bash
docker compose up --build
```

Then open <http://localhost:8000/docs>. It runs in demo mode unless a `.env` file with an API key
exists. The database is kept in a Docker volume (`ip-data`), so the watchlist survives restarts.

```bash
docker compose down              # stop
docker compose down -v           # stop AND delete the database volume
docker compose run --rm api pytest   # run the test suite inside the container
```

Without Compose:

```bash
docker build -t ip-threat-enrichment .
docker run --rm -p 8000:8000 ip-threat-enrichment
```

## 8. API reference with example requests

| Method | Path | Purpose |
|---|---|---|
| `POST` | `/ips` | Add an IP (validated, then enriched and scored) |
| `GET` | `/ips` | List entries, with filters, sorting and pagination |
| `GET` | `/ips/{id}` | One entry with full detail |
| `PATCH` | `/ips/{id}` | Update some of: status, notes, tags |
| `PUT` | `/ips/{id}` | Replace all editable fields (status, notes, tags) |
| `DELETE` | `/ips/{id}` | Remove an entry |
| `POST` | `/ips/{id}/refresh` | Re-run enrichment now, bypassing the cache |
| `POST` | `/ips/bulk` | Add a list of IPs (results reported per IP) |
| `POST` | `/import/log` | Upload a log file; every public IP in it is added |
| `GET` | `/stats` | Counts by tier/status/source and the riskiest IPs |
| `GET` | `/health` | App status and demo/live mode |
| `GET` | `/dashboard` | Web dashboard (HTML, not part of the JSON API) |

The examples use `curl` as on Mac/Linux or Git Bash. **On Windows PowerShell**, type `curl.exe` instead of
`curl` and put JSON bodies in a file (`-d "@body.json"`), or simply use the Swagger UI at `/docs`.
A PowerShell version of the first example:

```powershell
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8000/ips -ContentType "application/json" `
  -Body '{"ip_address": "45.155.205.233", "tags": ["ssh"]}'
```

Responses below come from a real demo-mode run (timestamps will differ). Long responses are shortened
with `"...": "..."`.

### POST /ips: add an IP

```bash
curl -X POST http://127.0.0.1:8000/ips \
  -H "Content-Type: application/json" \
  -d '{"ip_address": "45.155.205.233", "notes": "SSH brute force against bastion-01", "tags": ["ssh", "bruteforce"]}'
```

`201 Created`:

```json
{
  "id": 1,
  "ip_address": "45.155.205.233",
  "status": "new",
  "notes": "SSH brute force against bastion-01",
  "tags": ["ssh", "bruteforce"],
  "source": "manual",
  "created_at": "2026-12-03T06:34:03.913657Z",
  "updated_at": "2026-12-03T06:34:03.913657Z",
  "abuse_confidence_score": 78,
  "total_reports": 64,
  "num_distinct_users": 27,
  "last_reported_at": "2026-12-01T06:34:03Z",
  "country_code": "RU",
  "isp": "Example Hosting Ltd",
  "domain": "example-hosting.ru",
  "usage_type": "Data Center/Web Hosting/Transit",
  "is_tor": false,
  "is_whitelisted": false,
  "risk_score": 70.6,
  "risk_tier": "High",
  "risk_reasons": [
    "AbuseIPDB confidence score 78/100 (+39.0 pts)",
    "64 abuse reports (+13.6 pts)",
    "Reported by 27 distinct users (+8.1 pts)",
    "Last reported 2 days ago (+9.9 pts)"
  ],
  "last_checked_at": "2026-12-03T06:34:03.908642Z"
}
```

Optional fields: `status` (default `new`), `notes` (max 2000 chars), `tags` (max 20; letters, digits, `_ . : -`).

Errors:

```bash
curl -X POST http://127.0.0.1:8000/ips -H "Content-Type: application/json" -d '{"ip_address": "192.168.1.10"}'
```

`422 Unprocessable Entity`:

```json
{
  "error": {
    "code": "validation_error",
    "message": "192.168.1.10 is a private (internal network) address; only public IP addresses can be enriched.",
    "details": [
      {"field": "ip_address", "message": "192.168.1.10 is a private (internal network) address; only public IP addresses can be enriched."}
    ]
  }
}
```

Adding an IP that is already on the list gives `409 Conflict`:

```json
{"error": {"code": "conflict", "message": "45.155.205.233 is already on the watchlist.", "details": {"id": 1}}}
```

### POST /ips/bulk: add many IPs

```bash
curl -X POST http://127.0.0.1:8000/ips/bulk \
  -H "Content-Type: application/json" \
  -d '{"ips": ["185.220.101.1", "193.32.162.157", "8.8.8.8", "45.155.205.233", "10.0.0.5", "not-an-ip"], "tags": ["triage"]}'
```

`200 OK`. Each IP is reported separately, so one bad entry doesn't fail the batch:

```json
{
  "added": [
    {"id": 2, "ip_address": "185.220.101.1", "risk_score": 100.0, "risk_tier": "Critical", "...": "..."},
    {"id": 3, "ip_address": "193.32.162.157", "risk_score": 90.0, "risk_tier": "Critical", "...": "..."},
    {"id": 4, "ip_address": "8.8.8.8", "risk_score": 0.0, "risk_tier": "Low", "...": "..."}
  ],
  "already_exists": [{"ip_address": "45.155.205.233", "id": 1}],
  "rejected": [
    {"input": "10.0.0.5", "reason": "10.0.0.5 is a private (internal network) address; only public IP addresses can be enriched."},
    {"input": "not-an-ip", "reason": "'not-an-ip' is not a valid IPv4 or IPv6 address."}
  ],
  "enrichment_failed": [],
  "summary": {"submitted": 6, "added": 3, "already_exists": 1, "rejected": 2, "enrichment_failed": 0}
}
```

More than `MAX_BULK_IPS` (100) IPs gives `413 Payload Too Large`. If AbuseIPDB rate-limits partway through,
the remaining IPs are still saved (without a score) and listed under `enrichment_failed`. Run
`POST /ips/{id}/refresh` on them later.

### GET /ips: list, filter and sort

```bash
curl "http://127.0.0.1:8000/ips?risk_tier=Critical&sort_by=risk_score&order=desc"
```

```json
{
  "total": 2,
  "limit": 100,
  "offset": 0,
  "items": [
    {"id": 2, "ip_address": "185.220.101.1", "status": "new", "risk_score": 100.0, "risk_tier": "Critical", "is_tor": true, "...": "..."},
    {"id": 3, "ip_address": "193.32.162.157", "status": "new", "risk_score": 90.0, "risk_tier": "Critical", "is_tor": false, "...": "..."}
  ]
}
```

| Query parameter | Values | Default |
|---|---|---|
| `risk_tier` | `Low`, `Medium`, `High`, `Critical` | (all) |
| `status` | `new`, `investigating`, `blocked`, `cleared` | (all) |
| `source` | `manual`, `log_import` | (all) |
| `min_score` | 0-100 | (none) |
| `tag` | one tag, exact match | (none) |
| `sort_by` | `risk_score`, `created_at`, `updated_at`, `last_checked_at`, `ip_address`, `abuse_confidence_score` | `risk_score` |
| `order` | `asc`, `desc` | `desc` |
| `limit` / `offset` | 1-500 / 0+ | `100` / `0` |

More examples: `GET /ips?status=new&min_score=50` (untriaged risky IPs), `GET /ips?tag=ssh`,
`GET /ips?sort_by=created_at&order=asc&limit=20&offset=20`.

### GET /ips/{id}: one entry

```bash
curl http://127.0.0.1:8000/ips/2
```

```json
{
  "id": 2,
  "ip_address": "185.220.101.1",
  "status": "new",
  "notes": null,
  "tags": ["triage"],
  "source": "manual",
  "created_at": "2026-12-03T06:34:04.496381Z",
  "updated_at": "2026-12-03T06:34:04.496381Z",
  "abuse_confidence_score": 100,
  "total_reports": 2310,
  "num_distinct_users": 506,
  "last_reported_at": "2026-12-02T06:34:04Z",
  "country_code": "DE",
  "isp": "Example Tor Relay Association",
  "domain": "example-tor-relays.org",
  "usage_type": "Reserved",
  "is_tor": true,
  "is_whitelisted": false,
  "risk_score": 100.0,
  "risk_tier": "Critical",
  "risk_reasons": [
    "AbuseIPDB confidence score 100/100 (+50.0 pts)",
    "2310 abuse reports (+15.0 pts)",
    "Reported by 506 distinct users (+15.0 pts)",
    "Last reported 1 day ago (+10.0 pts)",
    "Tor exit node (+10.0 pts)"
  ],
  "last_checked_at": "2026-12-03T06:34:04.494383Z"
}
```

An unknown id gives `404`: `{"error": {"code": "not_found", "message": "Watchlist entry 99 not found.", "details": null}}`

### PATCH /ips/{id}: partial update

Only the fields you send change. Send `"notes": null` to clear notes, or `"tags": []` to clear tags.

```bash
curl -X PATCH http://127.0.0.1:8000/ips/1 \
  -H "Content-Type: application/json" \
  -d '{"status": "blocked", "notes": "Blocked at perimeter firewall, ticket SEC-142"}'
```

```json
{
  "id": 1,
  "ip_address": "45.155.205.233",
  "status": "blocked",
  "notes": "Blocked at perimeter firewall, ticket SEC-142",
  "tags": ["ssh", "bruteforce"],
  "updated_at": "2026-12-03T06:34:05.113886Z",
  "...": "..."
}
```

### PUT /ips/{id}: full replace

All three editable fields are required (`notes` may be `null`). The IP and its enrichment data can't be
edited.

```bash
curl -X PUT http://127.0.0.1:8000/ips/4 \
  -H "Content-Type: application/json" \
  -d '{"status": "cleared", "notes": "Google Public DNS - false positive", "tags": ["false-positive"]}'
```

```json
{"id": 4, "ip_address": "8.8.8.8", "status": "cleared", "notes": "Google Public DNS - false positive", "tags": ["false-positive"], "...": "..."}
```

### DELETE /ips/{id}

```bash
curl -i -X DELETE http://127.0.0.1:8000/ips/4
```

`204 No Content` (empty body). Ids of deleted entries are never reused.

### POST /ips/{id}/refresh: re-enrich now

Skips the cache and queries AbuseIPDB again, then re-scores.

```bash
curl -X POST http://127.0.0.1:8000/ips/1/refresh
```

```json
{"id": 1, "ip_address": "45.155.205.233", "risk_score": 70.6, "risk_tier": "High", "last_checked_at": "2026-12-03T06:34:05.485472Z", "...": "..."}
```

If AbuseIPDB is rate-limiting, you get `429` with a `Retry-After` header and the old data is kept:

```json
{"error": {"code": "rate_limited", "message": "AbuseIPDB rate limit reached. Try again later.", "details": {"retry_after_seconds": 3600}}}
```

### POST /import/log: import a log file

Upload any plain-text log as `multipart/form-data` (field `file`), with optional comma-separated `tags`.

```bash
curl -X POST http://127.0.0.1:8000/import/log \
  -F "file=@samples/auth.log" \
  -F "tags=ssh,bastion-01"
```

```json
{
  "added": [
    {"id": 4, "ip_address": "45.33.32.156", "risk_tier": "Medium", "source": "log_import", "...": "..."},
    {"id": 5, "ip_address": "91.240.118.172", "risk_tier": "Low", "source": "log_import", "...": "..."},
    {"id": 6, "ip_address": "141.98.11.23", "risk_tier": "Low", "source": "log_import", "...": "..."},
    {"id": 7, "ip_address": "2a06:4880:1000::b", "risk_tier": "Critical", "source": "log_import", "...": "..."}
  ],
  "already_exists": [
    {"ip_address": "45.155.205.233", "id": 1},
    {"ip_address": "193.32.162.157", "id": 3},
    {"ip_address": "185.220.101.1", "id": 2}
  ],
  "rejected": [
    {"input": "10.20.0.15", "reason": "10.20.0.15 is a private (internal network) address; only public IP addresses can be enriched."},
    {"input": "192.168.1.50", "reason": "192.168.1.50 is a private (internal network) address; only public IP addresses can be enriched."},
    {"input": "127.0.0.1", "reason": "127.0.0.1 is a loopback address; only public IP addresses can be enriched."}
  ],
  "enrichment_failed": [],
  "summary": {"submitted": 10, "added": 4, "already_exists": 3, "rejected": 3, "enrichment_failed": 0},
  "filename": "auth.log",
  "lines_scanned": 16,
  "unique_ips_found": 10,
  "truncated": false
}
```

Imported entries get `source: "log_import"` and the note `Imported from auth.log`. Files over 1 MiB give
`413`; binary files give `415`. At most `MAX_IPS_PER_IMPORT` (500) public IPs are enriched per file, and
`truncated: true` says when more were found. Also try `samples/access.log` (web server log).

### GET /stats: summary

```bash
curl "http://127.0.0.1:8000/stats?top=3"
```

```json
{
  "total_entries": 7,
  "by_tier": {"Low": 2, "Medium": 1, "High": 1, "Critical": 3, "Unscored": 0},
  "by_status": {"new": 6, "investigating": 0, "blocked": 1, "cleared": 0},
  "by_source": {"manual": 3, "log_import": 4},
  "average_risk_score": 60.0,
  "top_riskiest": [
    {"id": 2, "ip_address": "185.220.101.1", "risk_score": 100.0, "risk_tier": "Critical", "status": "new"},
    {"id": 3, "ip_address": "193.32.162.157", "risk_score": 90.0, "risk_tier": "Critical", "status": "new"},
    {"id": 7, "ip_address": "2a06:4880:1000::b", "risk_score": 90.0, "risk_tier": "Critical", "status": "new"}
  ]
}
```

`top` is 1-50 (default 10). `Unscored` counts entries whose enrichment failed (e.g. rate limit).

### GET /health

```bash
curl http://127.0.0.1:8000/health
```

```json
{"status": "ok", "app": "IP Threat Enrichment Tool", "version": "1.0.0", "mode": "demo", "cache_ttl_hours": 24.0}
```

### Error format

Every error, whatever its cause, has the same shape:

```json
{"error": {"code": "<stable machine-readable code>", "message": "<human-readable message>", "details": <extra info or null>}}
```

| Status | `code` | When |
|---|---|---|
| 404 | `not_found` | Unknown id or path |
| 405 | `method_not_allowed` | Wrong HTTP method |
| 409 | `conflict` | IP already on the watchlist |
| 413 | `payload_too_large` | Too many bulk IPs, file or body too large |
| 415 | `unsupported_media_type` | Uploaded file is binary |
| 422 | `validation_error` | Bad input; `details` lists each field and message |
| 429 | `rate_limited` | AbuseIPDB daily limit reached (`Retry-After` header set) |
| 500 | `internal_error` | Unexpected bug; generic message only, details go to the server log |
| 502 | `upstream_error` | AbuseIPDB unreachable, bad API key, or unexpected response |

## 9. How the risk score works

The score is calculated in [`app/risk.py`](app/risk.py): a short, commented function with no hidden logic.
It adds up **five factors**, each worth up to a fixed number of points. The weights total 100 and live in
one place, `RISK_WEIGHTS` in [`app/config.py`](app/config.py), so they are easy to tune.

| Factor | Max points | How it's calculated | Why |
|---|---|---|---|
| **Abuse confidence** | 50 | `abuseConfidenceScore / 100 × 50` | AbuseIPDB's own judgment, which already weighs report quality, so it is the strongest signal |
| **Report volume** | 15 | `log10(1 + reports) / log10(101) × 15`, capped at 15 | Log scale: going from 0 to 10 reports matters much more than 1,000 to 1,010. Full points at 100+ reports |
| **Distinct reporters** | 15 | `users / 50 × 15`, capped at 15 | Many independent reporters means a real, widespread problem rather than one noisy reporter. Full points at 50+ users |
| **Recency** | 10 | Full points if reported within 1 day, falling in a straight line to 0 at 90 days (or never reported) | A report from yesterday matters more than one from three months ago |
| **Tor exit node** | 10 | 10 if `isTor`, else 0 | Tor exits hide the real attacker and are often used for abuse; analysts usually want them flagged |

**Whitelist adjustment:** if AbuseIPDB marks an IP as *whitelisted* (known-good infrastructure such as
major DNS resolvers), the total is multiplied by **0.25**.

**Tiers:**

| Score | Tier | Suggested action |
|---|---|---|
| 75-100 | **Critical** | Block / investigate now |
| 50-74.9 | **High** | Investigate soon |
| 25-49.9 | **Medium** | Monitor |
| 0-24.9 | **Low** | Probably benign |

**Worked example** (`45.155.205.233` in demo mode: confidence 78, 64 reports, 27 users, last reported 2 days ago, not Tor):

```
abuse confidence     78/100 × 50                          = 39.0
report volume        log10(65)/log10(101) × 15            = 13.6
distinct reporters   27/50 × 15                           =  8.1
recency              (90 - 2)/(90 - 1) × 10               =  9.9
Tor                                                       =  0.0
                                                   total  = 70.6  → High
```

The API returns this breakdown as `risk_reasons`, so an analyst can see *why* an IP is rated the way it is.

**Tuning:** change `RISK_WEIGHTS`, the saturation points (`REPORT_VOLUME_SATURATION`,
`DISTINCT_REPORTERS_SATURATION`, `RECENCY_FULL_DAYS`, `RECENCY_ZERO_DAYS`), `WHITELIST_MULTIPLIER` or the
`RISK_TIERS` boundaries in `app/config.py`. Existing entries are re-scored the next time they're refreshed.

## 10. Security decisions

Since this is a security tool, it is built defensively itself:

| Practice | Where | Detail |
|---|---|---|
| **Secrets kept out of code** | `app/config.py`, `.env.example`, `.gitignore`, `.dockerignore` | The API key is read only from the environment / `.env`. `.env` and database files are git-ignored and excluded from Docker images. `.env.example` documents settings without a real key. |
| **API key never logged or leaked** | `app/config.py`, `app/services/abuseipdb.py` | Stored as a Pydantic `SecretStr` (prints as `**********`). Sent only in the `Key` header, never in the URL. A test checks that log output never contains the key. |
| **Strict IP validation** | `app/validation.py` | Malformed IPs, network ranges (`/24`), IPv6 zone IDs and leading-zero octets are rejected. **Private, loopback, link-local, multicast, reserved, documentation, CGNAT and unspecified ranges are rejected with a 422 and a clear reason.** IPv4-mapped IPv6 (`::ffff:10.0.0.1`) is unwrapped so it can't get around the check. This avoids wasting lookups and avoids leaking internal network details to a third party. |
| **Strict request schemas** | `app/schemas.py` | Unknown fields are rejected (`extra="forbid"`). Notes, tags and list lengths have limits, and tags use a restricted character set. |
| **Size limits** | `app/middleware.py`, `app/routers/` | Request bodies are limited (checks both `Content-Length` and streamed bytes). Uploads are read in chunks and refused above `MAX_UPLOAD_BYTES`. Bulk requests are capped at `MAX_BULK_IPS`. One import enriches at most `MAX_IPS_PER_IMPORT` IPs. Binary uploads are refused. Uploaded file names are reduced to a safe base name. |
| **No stack traces in responses** | `app/errors.py` | All errors use one JSON format. Unexpected exceptions return a generic `500 internal_error`, and the traceback goes only to the server log. |
| **Logging** | throughout | Every enrichment call (IP, HTTP status, time taken, cache hit/miss), rate-limit events and errors are logged. Demo/live mode is logged at startup. |
| **Rate limit respected** | `app/services/abuseipdb.py`, `app/services/enrichment.py` | 24h cache. On HTTP 429 the client honours `Retry-After` and makes **no further calls** until it expires. 5xx and network errors are retried with exponential back-off. |
| **SQL injection safe** | SQLAlchemy ORM | All queries are parameterized. The tag filter's `LIKE` escapes wildcards and validates its input. |
| **Dashboard hardened against XSS** | `app/static/dashboard.js`, `app/routers/dashboard.py` | Data (ISP names, notes, tags) is inserted with `textContent`, never `innerHTML`. The page is served with a strict `Content-Security-Policy` (no inline scripts, same-origin requests only, no framing) plus `X-Content-Type-Options: nosniff`. |
| **Least privilege in Docker** | `Dockerfile` | The container runs as an unprivileged user. |

## 11. Running the tests

With the virtual environment activated (see section 5):

```bash
pytest
```

Expected result: `170 passed`. Use `pytest -v` to see every test name.

The tests need **no API key and no internet**. AbuseIPDB is fully mocked: API tests use a fake client, and
the live client is tested against `httpx.MockTransport`. Each test gets its own temporary SQLite
database, so your `ip_threat.db` is never touched.

| File | What it covers |
|---|---|
| `tests/test_validation.py` | IP validation (valid, malformed, every non-public range) and tag rules |
| `tests/test_risk.py` | Each scoring factor, caps, recency decay, Tor, whitelist, tier boundaries, reason text |
| `tests/test_log_parser.py` | IP extraction from auth/access logs, IPv6, false positives (timestamps, versions) |
| `tests/test_abuseipdb_client.py` | Request format, **429 handling and back-off**, retries, errors, key never logged, demo fixtures |
| `tests/test_cache.py` | Cache hit, expiry, forced refresh, configurable TTL, demo/live separation |
| `tests/test_api_ips.py` | Every `/ips` endpoint: success, filters, sorting, pagination, 404/409/413/422/429/502 |
| `tests/test_api_import.py` | Log upload: sample file, existing IPs, size/binary limits, truncation, file names |
| `tests/test_api_misc.py` | `/health`, `/stats`, error format, no stack-trace leaks, body size limit, OpenAPI docs |
| `tests/test_dashboard.py` | Dashboard page, security headers, static files |

## 12. Known limitations and future improvements

**Limitations**

- **The dashboard is deliberately simple:** no pagination beyond 500 rows, no editing of notes/tags
  (use the API or `/docs`), and it reloads data after each action rather than updating live.
- **No authentication.** Anyone who can reach the API can change the watchlist. It's meant for local or
  internal use; don't expose it to the internet as it is.
- **SQLite** is fine for one analyst but not for many concurrent writers. `DATABASE_URL` can point to
  PostgreSQL (with the `psycopg` driver installed), but that hasn't been tested.
- **Enrichment is synchronous.** A large log import makes one AbuseIPDB call per new IP inside the request,
  so a 500-IP import in live mode can take a while (and uses 500 of the 1,000 daily lookups).
- **No database migrations.** Tables are created on startup; after changing `models.py`, delete
  `ip_threat.db` (there is no Alembic).
- **Rate-limit back-off state is kept in memory**, so it resets when the server restarts (AbuseIPDB will
  just answer 429 again).
- **Log parsing is format-agnostic** and takes every IP it finds, including, for example, your own server's
  public IP if it appears in the log.
- **Risk scores aren't recalculated automatically** as time passes (the recency factor changes); use refresh.
- **Demo data is synthetic.** It does not describe the real reputation of the demo IPs.

**Future improvements**

- API-key or OAuth2 authentication with roles (read-only vs analyst)
- Background job queue (e.g. Celery/RQ or FastAPI background tasks) for large imports, and a scheduled re-check of stale entries
- More threat-intel sources (VirusTotal, GreyNoise, Shodan) combined into the score
- Export to firewall blocklists (iptables/nftables, CSV, STIX)
- Alembic migrations and PostgreSQL support
- Store AbuseIPDB report categories (brute-force, port scan, ...) and use them in the score
- Audit history of status changes per entry
