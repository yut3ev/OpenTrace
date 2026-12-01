<p align="center">
  <img src="docs/assets/opentrace-banner.png" alt="OpenTrace OSINT - Evidence-First Intelligence Engine" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/yut3ev/OpenTrace-OSINT/actions/workflows/ci.yml"><img src="https://github.com/yut3ev/OpenTrace-OSINT/actions/workflows/ci.yml/badge.svg" alt="CI Pipeline" /></a>
  <img src="https://img.shields.io/badge/tests-332%20passed-brightgreen.svg" alt="332 Tests Passed" />
  <img src="https://img.shields.io/badge/sources-100%20curated%20%7C%201%2C185+%20adapters-blue.svg" alt="Curated & Active Sources" />
  <img src="https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-blue.svg" alt="Python 3.11+" />
  <img src="https://img.shields.io/badge/FastAPI-0.115+-009688.svg?logo=fastapi" alt="FastAPI" />
  <img src="https://img.shields.io/badge/React-18.3+-61DAFB.svg?logo=react" alt="React 18" />
  <img src="https://img.shields.io/badge/TypeScript-5.5+-3178C6.svg?logo=typescript" alt="TypeScript" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-yellow.svg" alt="License: MIT" /></a>
</p>

---

## 1. Overview

**OpenTrace OSINT** is a modular, high-performance, evidence-first digital footprint investigation platform. OpenTrace performs structured, bounded investigations across **usernames, email addresses, phone-number metadata, public names, web domains, IP addresses, public Telegram channels, and breach exposure metadata**.

The platform relies **strictly on lawful, public, and open sources** with zero paid API requirements ($0/month operating cost). Every finding includes cryptographic evidence provenance (`SHA-256`), conservative status classifications, and transparent confidence ratings.

---

## 2. Key Features

- **Broad Multi-Source Coverage:** 1,185+ active execution adapters and 156 manifest sources spanning social networks, code repositories, multilingual name intelligence, gaming platforms, DNS records, Certificate Transparency logs, IP/ASN infrastructure, Telegram intelligence, breach metadata, and scholarly indexes.
- **Deep Profile Extraction & Unified SOCMINT:** Extract rich public profile metadata (display names, public bios, high-res avatar URLs, follower metrics, public activity events, and media galleries) unified into structured intelligence dossiers.
- **Interactive Link Graph Investigation:** Interactive canvas visualizer featuring force-directed layouts, entity-type filtering, degree centrality analysis, shortest path calculations, and graph exports.
- **GEOINT Mapping & Spatial Contradiction Engine:** Built-in offline gazetteer with distance calculation (Haversine) detecting geospatial anomalies across disparate public profiles.
- **Forensic Evidence Vault (ISO 28500 WARC):** Capture raw HTTP snapshots, export standard WARC web archive containers, and generate tamper-evident, SHA-256 hash-chained Chain-of-Custody forensic ledgers.
- **CTI IOC Engine (STIX 2.1 & MISP):** Transform investigation findings into structured Indicators of Compromise and export compliant STIX 2.1 bundles and MISP events.
- **Local AI Analyst (Ollama):** Synthesize findings into structured executive intelligence briefings and pivot recommendations using local offline LLMs with deterministic offline fallbacks.
- **Dynamic Hot-Pluggable Plugin System:** Drop custom OSINT adapter Python modules into a directory for automatic runtime discovery, validation, and registry injection.
- **Scheduled Monitoring & Diff Alerting:** Continuously monitor target entities, compare cryptographic snapshots, detect newly discovered or removed footprints, and send automated notifications.
- **Cross-Platform Desktop Application (Tauri 2.0):** Run as a native, lightweight desktop suite on Windows, macOS, and Linux with local vault access and offline operation.
- **Evidence-First Provenance:** Every observation captures raw cryptographic hashes (`SHA-256`), canonical target references, HTTP status codes, retrieval timestamps, and transparent confidence ratings.
- **Strict Tenant & User Isolation:** Scoped database access ensures multi-user environments cannot access other investigators' results with anti-enumeration 404 responses.
- **Anti-SSRF Egress Guard:** Built-in network validation blocks private subnets (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), loopbacks (`127.0.0.0/8`), link-local metadata (`169.254.169.254`), and internal hostnames.
- **Zero-Cost Deployment:** Engineered to run with bounded memory footprints (~85 MB) and strictly zero paid API subscriptions.

---

## 3. Architecture Overview

OpenTrace is built on a clean decoupled architecture separating UI, API, concurrency scheduling, source adapters, and persistence.

```mermaid
flowchart TD
    Client["Client Interfaces<br/>(React 18 Web Dashboard / Typer CLI / REST API)"]
    Auth["Security & Auth Layer<br/>(CORS, JWT/bcrypt, Rate Limiting, Anti-SSRF Guard)"]
    Orch["Investigation Orchestrator<br/>(Input Validation, Normalization, Event Bus)"]
    Scheduler["Bounded Concurrency Scheduler<br/>(Global & Per-Host Semaphores, Timeouts)"]
    
    subgraph Adapters ["1,185+ Active Source Adapters"]
        UserAdapters["Username Modules (855+)<br/>WhatsMyName, Sherlock, Maigret, GoSearch, GitHub, etc."]
        EmailAdapters["Email & Breach Modules (18+)<br/>DNS MX, SPF/DMARC, Gravatar, PGP, Breach Metadata"]
        PhoneAdapters["Phone Modules (14+)<br/>E.164, Numbering Plans, Carrier Allocation"]
        NameAdapters["Name & Scholar Modules (24+)<br/>Wikidata, Wikipedia, CrossRef, Semantic Scholar"]
        WebAdapters["Web & IP Modules (29+)<br/>RDAP, DNS, TLS, ASN, Geolocation, Open Web"]
    end
    
    Storage["Data Storage Layer<br/>(SQLite with WAL Mode / Async Thread-Safe In-Memory)"]
    Exporters["Report Exporters<br/>(Sanitized JSON, CSV with Anti-Formula Injection, CSP HTML)"]

    Client -->|Bearer JWT / API Key| Auth
    Auth --> Orch
    Orch --> Scheduler
    Scheduler --> Adapters
    Adapters -->|Typed Findings & Evidence| Storage
    Storage --> Exporters
```

---

## 4. Supported Search Types

| Search Type | Canonical Key | Description | Example Target |
|:---|:---|:---|:---|
| **Username** | `username` | Searches across 855+ public platforms (WhatsMyName, Sherlock, Maigret, GoSearch, dev, social, gaming) with soft-404 false-positive filtering. | `octocat`, `torvalds` |
| **Email** | `email` | Performs RFC 5321 syntax verification, DNS MX/SPF/DMARC infrastructure audits, throwaway domain checks, public Gravatar profiles, and GitHub commit handle discovery. | `user@example.com` |
| **Phone** | `phone` | ITU-T E.164 normalization, international dial formats, carrier prefix allocation, geographic timezone derivation, and number type validation. | `+14155552671` |
| **Name** | `name` | Encyclopedic identity resolution via Wikidata entities, Wikipedia biographical entries, and scholarly indexing across Semantic Scholar, CrossRef, and arXiv. | `Alan Turing`, `Ada Lovelace` |
| **Web** | `web` | Domain WHOIS/RDAP, DNS, TLS certificate transparency, and passive web discovery. | `example.org` |
| **IP** | `ip` | ASN, RDAP, geolocation, and passive CTI/threat-intel lookups. | `8.8.8.8` |

---

## 5. Source Integrations Catalog

OpenTrace includes **1,185+ active execution adapters** and **156 manifest sources** operating 100% free with zero paid API dependencies (plus **100 curated direct-search references**):

- **Username Discovery (855+ Platforms):**
  - Powered by unified **WhatsMyName**, **Sherlock**, **Maigret**, **GoSearch**, and native platform adapters across Developer & Code Registries, Social & Communities, Gaming & Creative, Knowledge & Learning, Forums & Blogging, and Registries & Identity.
- **Email Metadata, Breach & Security (18+ Modules):** RFC syntax validation, DNS MX/SPF/DMARC/DKIM audits, disposable domain detection (500+ domains), public Gravatar profiles, GitHub commit attribution, PGP HKP keyservers, breach metadata aggregation, and k-Anonymity password checks (SHA-1 5-char prefix only).
- **Phone Number Analysis (14+ Modules):** ITU-T E.164 normalization, international format representations, national carrier prefix allocation, geographic timezone resolution, number validation, and optional authorized verifiers.
- **Name & Scholarly Records (24+ Modules):** Wikidata Q-identities, Wikipedia biographies, Semantic Scholar academic graph, DBLP bibliography, OpenAlex scientific index, CrossRef metadata, and arXiv preprints.
- **Web, DNS, TLS & IP Intelligence (29+ Modules):** WHOIS/RDAP, DNS records, `crt.sh` Certificate Transparency logs, RFC 9116 `security.txt`, ASN & geolocation lookups, and DuckDuckGo / Open Web passive discovery.
- **Telegram Public Intelligence (7 Evaluated Engines):** Native public profile & `t.me/s/` channel/post extraction (`silvertgosint`, `Telerecon`, `TeleGraphite`, `tme-s`, `Telephasma`, `tgspyder`, plus optional `TELEGRAM_BOT_TOKEN` authorized scope via `tosint`).

---

## 6. Screenshots Gallery & Analyst Usage Guide

<p align="center">
  <b>Landing Page &amp; Live Reconnaissance Overview</b><br />
  <img src="docs/assets/screenshot-landing.png" alt="OpenTrace Landing Page" width="90%" />
</p>

<p align="center">
  <b>Operational Reconnaissance Console (Live SSE Streaming)</b><br />
  <img src="docs/assets/screenshot-dashboard.png" alt="OpenTrace Investigation Console" width="90%" />
</p>

<p align="center">
  <b>1,185+ Source Catalog &amp; Adapter Registry</b><br />
  <img src="docs/assets/screenshot-sources.png" alt="OpenTrace Sources Catalog" width="90%" />
</p>

### How to Use OpenTrace (Step-by-Step Analyst Workflow)

```mermaid
flowchart LR
    A["1. Sign In / Register<br/>(#/register or #/login)"] --> B["2. Launch Scan<br/>(Console · Presets &amp; Filters)"]
    B --> C["3. Stream Findings<br/>(Live SSE · Evidence Drawer)"]
    C --> D["4. Inspect Dossier<br/>(6 Tabs · Force Graph · GEOINT)"]
    D --> E["5. Export &amp; Audit<br/>(JSON · CSV · GraphML · HTML · WARC)"]
```

1. **Create an Analyst Account (`#/register`)**: Sign up locally — all investigations are tenant-isolated to your workspace. Press **`Ctrl+K`** (or **`Cmd+K`**) anywhere inside the app to open the **Command Palette** and jump between views or recent dossiers instantly.
2. **Run an Investigation (`#/app/console`)**:
   - Choose a preset (**Quick** / **Standard** / **Deep**) and switch between **Unified** (single target: `username`, `email`, `phone`, `name`, `web`, `ip`) or **Multi-Field** mode.
   - Filter by the **6 Source Categories**, optionally run a **Dry run** to preview eligible modules and estimated runtime, then click **Launch Investigation** to watch findings stream live via SSE.
   - Click any row in **Current findings** to open the **Evidence Drawer** with raw payloads, HTTP status, and SHA-256 provenance.
3. **Explore the 6-Tab Dossier (`#/app/dossier`)**:
   - **Profile & Accounts** · **Activity Timeline** (UTC chronological) · **Public Media** · **Link Analysis Graph** (interactive Canvas force-directed spiderweb with drag, zoom, pin, physics sliders, correlation arcs, and PNG/JSON/GraphML export) · **Geospatial GEOINT** (map + local EXIF GPS extractor) · **Raw Evidence & Sources** (with curated Direct Search Links).
4. **Specialized Modules**:
   - **Telegram Lookup (`#/app/telegram`)**: Query public `@username` profiles or `t.me/s/<channel>` public channels/posts, run adapter self-tests, and export HTML/JSON reports.
   - **Leaks & Exposure (`#/app/leaks`)**: Check metadata exposure across emails, usernames, names, phones, domains, and IPs, plus run local **k-Anonymity** password prefix checks (secrets are never displayed).
   - **System Health & Verification (`#/app/health`)**: Run live self-healing audits across all 8 architectural pillars directly from the UI.

---

## 7. Technology Stack

- **Backend:** Python 3.11+ / FastAPI / Pydantic v2 / HTTPX / Typer / Rich / bcrypt / PyJWT
- **Frontend:** React 18 / TypeScript / Vite / Self-Hosted WOFF2 Typography / Canvas Force-Directed Graph
- **Storage:** SQLite (WAL mode, foreign keys, versioned migrations), PostgreSQL, & Thread-safe Async Memory Storage
- **Security & Quality:** Ruff (linter/formatter) / Mypy (strict type checking) / Pytest (332 unit & integration tests) / Built-in Self-Healing Audit (`opentrace.audit`)
- **Deployment:** Docker / Docker Compose / Multi-stage container builds

---

## 8. Prerequisites

- **Python:** 3.11, 3.12, or 3.13
- **Node.js:** 18.0.0 or higher
- **Git:** Version 2.20+
- *(Optional)* **Docker & Docker Compose** for containerized deployments.

---

## 9. Step-by-Step Installation

```bash
# 1. Clone the repository
git clone https://github.com/yut3ev/OpenTrace-OSINT.git
cd OpenTrace-OSINT

# 2. Set up Python virtual environment
python -m venv .venv

# On Linux/macOS:
source .venv/bin/activate

# On Windows (PowerShell):
.\.venv\Scripts\Activate.ps1

# 3. Install backend with development and test dependencies
pip install -e ".[dev]"

# 4. Install and build frontend assets
cd frontend
npm install
npm run build
cd ..
```

---

## 10. Environment Variables Configuration

Copy `.env.example` to create your local `.env`:

```bash
cp .env.example .env
```

| Variable | Default | Description |
|:---|:---|:---|
| `OPENTRACE_STORAGE_MODE` | `memory` | Storage backend: `memory` (in-memory) or `sqlite` (persistent). |
| `OPENTRACE_SQLITE_PATH` | `opentrace.db` | File path for SQLite database when mode is `sqlite`. |
| `OPENTRACE_MAX_CONCURRENCY` | `5` | Maximum global concurrent adapter executions. |
| `OPENTRACE_PER_HOST_CONCURRENCY` | `2` | Maximum concurrent requests to the same hostname. |
| `OPENTRACE_DEFAULT_TIMEOUT` | `10.0` | Default HTTP timeout per module request (seconds). |
| `OPENTRACE_MAX_RUNTIME` | `60.0` | Maximum overall investigation timeout (seconds). |
| `OPENTRACE_JWT_SECRET` | *(development key)* | Secret key used to sign session JWTs. Change in production! |
| `OPENTRACE_ACCESS_TOKEN_EXPIRE_MINUTES` | `10080` | JWT token validity lifetime (default: 7 days). |
| `OPENTRACE_CORS_ORIGINS` | `http://localhost:5173,...` | Comma-separated list of allowed CORS origins. |
| `OPENTRACE_LOG_LEVEL` | `INFO` | Logging level (`DEBUG`, `INFO`, `WARNING`, `ERROR`). |

---

## 11. Database Setup & Migrations

When using persistent mode (`OPENTRACE_STORAGE_MODE=sqlite`):

- OpenTrace automatically applies database migrations on startup.
- WAL (Write-Ahead Logging) mode and foreign key constraints are enabled automatically.
- Database file defaults to `opentrace.db` in the repository root.
- To reset or re-initialize the database, delete `opentrace.db` or specify a new `OPENTRACE_SQLITE_PATH`.

---

## 12. Running the Application

### Option A: Local Development (Separate Terminals)

**Terminal 1 — FastAPI Backend:**
```bash
uvicorn opentrace.api.app:app --host 0.0.0.0 --port 8000 --reload
```
- API Endpoint: `http://localhost:8000`
- Interactive Swagger UI: `http://localhost:8000/docs`
- ReDoc UI: `http://localhost:8000/redoc`

**Terminal 2 — React Frontend:**
```bash
cd frontend
npm run dev
```
- Web Application: `http://localhost:5173`

### Option B: Docker Compose (Single Command)

```bash
docker compose up --build -d
```
Access the unified application at `http://localhost:8000`.

---

## 13. CLI Usage Examples

The OpenTrace CLI is powered by Typer and Rich:

```bash
# Username investigation across 118 platforms
opentrace investigate -u octocat

# Email metadata and DNS security investigation
opentrace investigate -e user@example.com

# Phone numbering format and carrier prefix lookup
opentrace investigate -p "+14155552671"

# Multi-target combined investigation
opentrace investigate -u octocat -e user@example.com

# Validate all adapters against deterministic fixtures
opentrace validate-sources --fixtures

# Export investigation findings
opentrace export <INVESTIGATION_ID> -f html -o report.html
opentrace export <INVESTIGATION_ID> -f json -o report.json
opentrace export <INVESTIGATION_ID> -f csv -o report.csv

# List all available source modules
opentrace sources list
```

### Automated Self-Verification & Health Audit

OpenTrace includes a standalone, self-healing verification engine that performs real-time health checks across security boundaries (SSRF, credential stripping, HMAC integrity), API routers, database query parameterization, and OSINT source registries:

```bash
# Run comprehensive terminal audit
python -m opentrace.audit

# Export audit results as JSON or Markdown
python -m opentrace.audit --format json --output audit-results.json
python -m opentrace.audit --format markdown --output audit-report.md
```

---

## 14. REST API Overview

All protected endpoints accept `Authorization: Bearer <JWT>` or `X-API-Key: <KEY>`.

| Method | Endpoint | Description |
|:---|:---|:---|
| `GET` | `/health` | Service health status and version info |
| `POST` | `/api/v1/auth/register` | Register a new user account |
| `POST` | `/api/v1/auth/login` | Authenticate and obtain JWT access token |
| `GET` | `/api/v1/auth/me` | Retrieve profile of currently authenticated user |
| `POST` | `/api/v1/investigations` | Start a new synchronous investigation |
| `POST` | `/api/v1/investigations/stream` | Start an investigation asynchronously for live SSE streaming |
| `POST` | `/api/v1/investigations/dry-run` | Preview eligible modules and estimated runtime without executing |
| `GET` | `/api/v1/investigations/{id}` | Retrieve investigation status, findings, and metrics |
| `GET` | `/api/v1/investigations/{id}/events` | Real-time Server-Sent Events (SSE) stream |
| `POST` | `/api/v1/investigations/{id}/cancel` | Cancel an ongoing investigation (retains partial findings) |
| `POST` | `/api/v1/investigations/{id}/retry` | Retry failed, rate-limited, or unavailable adapters |
| `DELETE` | `/api/v1/investigations/{id}` | Delete investigation and associated findings |
| `GET` | `/api/v1/sources` | Filter and search the source manifest registry |
| `PATCH` | `/api/v1/sources/{id}` | Enable or disable a source module at runtime |
| `GET` | `/api/v1/stats` | Platform coverage metrics, adapter counts, and 90-day series |
| `POST` | `/api/v1/telegram/investigate` | Run public Telegram profile/channel intelligence lookup |
| `POST` | `/api/v1/breach/search` | Check breach/paste exposure metadata (no secrets exposed) |
| `GET` | `/api/v1/audit` / `POST /api/v1/audit/verify` | Query and verify tamper-evident hash-chained audit log |
| `GET` / `POST` / `DELETE` | `/api/v1/tokens` | Manage SHA-256-hashed personal access tokens |
| `GET` | `/api/v1/health/system-verification` | Retrieve or run live 8-pillar system verification audit |
| `GET` | `/api/v1/investigations/{id}/export` | Export `json`, `csv`, `html`, `graphml`, `graph_json`, `warc`, `custody`, `stix`, or `misp` |

Interactive Swagger documentation is available at [`/docs`](http://localhost:8000/docs).

---

## 15. Production Deployment (Render + Vercel + PostgreSQL)

OpenTrace is architected for seamless zero-cost deployment on public cloud free tiers:

### Backend Deployment on Render (FastAPI + Docker + PostgreSQL)
Render's Free Web Service plan runs containers with an ephemeral filesystem, and **Render Disks (`disk:`) are not supported on the free plan**.
To provide true persistent storage with zero cost:
1. Connect your repository to [Render](https://render.com) and click **New > Blueprint Instance**.
2. Select your repository. Render automatically reads `render.yaml` to provision:
   - **`opentrace-api`**: FastAPI Docker Web Service built using the repository `Dockerfile`. Listens dynamically on Render's `$PORT`, with health checks at `/health` (HTTP 200).
   - **`opentrace-db`**: Free Managed PostgreSQL database instance, with `DATABASE_URL` automatically connected to the API.
3. OpenTrace automatically applies database migrations on startup.
4. Once deployed, copy your backend URL (e.g. `https://opentrace-api.onrender.com`).

*(Alternative: You can also use serverless PostgreSQL providers like [Neon.tech](https://neon.tech) or [Supabase](https://supabase.com) by setting `DATABASE_URL` in your Render environment variables).*

### Frontend Deployment on Vercel (React + TypeScript + Vite)
1. Import your `OpenTrace-OSINT` repository into [Vercel](https://vercel.com).
2. Under **Project Settings > Environment Variables**, add:
   - `VITE_API_BASE_URL`: `https://opentrace-api.onrender.com` (your Render backend URL without trailing slash).
3. Click **Deploy**. Vercel compiles the React SPA with automatic HTTPS and SPA routing via `vercel.json`.
4. In your Render Dashboard, add your Vercel frontend URL to `OPENTRACE_CORS_ORIGINS` (e.g. `https://opentrace-osint.vercel.app,http://localhost:5173`).

---

## 16. Testing & Quality Assurance

OpenTrace maintains 100% mocked offline tests to guarantee deterministic CI/CD verification:

```bash
# Run complete test suite (332 tests)
pytest -v

# Run with test coverage analysis
pytest --cov=opentrace --cov-report=term-missing

# Run code style formatting & linting
ruff check .
ruff format --check .

# Run static type checking across all modules
mypy src/opentrace

# Run frontend linting & production build
cd frontend
npm run lint
npm run build
cd ..
```

---

## 17. Troubleshooting Common Issues

- **CORS Errors in Browser:**
  Ensure `OPENTRACE_CORS_ORIGINS` in your `.env` includes `http://localhost:5173` (or your custom frontend host).
- **Port Conflicts (`8000` or `5173` already in use):**
  Change the backend port via `uvicorn opentrace.api.app:app --port 8080` and adjust `frontend/vite.config.ts` proxy settings, or start Vite on another port via `npm run dev -- --port 5174`.
- **Target Rate Limiting:**
  If public services return HTTP 429 (`rate_limited`), decrease `OPENTRACE_MAX_CONCURRENCY` to `2` or `3` and increase `OPENTRACE_DEFAULT_TIMEOUT` to `15.0`.
- **SQLite Database Locked:**
  Ensure multiple processes are not holding exclusive write locks without WAL mode enabled. OpenTrace automatically configures WAL mode on startup.

---

## 18. Security, Ethics & Responsible Use

OpenTrace is built strictly for lawful digital forensics, authorized security investigations, research, and personal privacy audits.

- **Lawful Sources Only:** Only public, unauthenticated web pages or APIs explicitly permitted by terms of service are queried.
- **No Private Probing:** Does not perform SMTP mailbox probing, password cracking, credential stuffing, or paywall/CAPTCHA bypass.
- **Tenant Isolation:** Cross-tenant resource queries return HTTP 404 to eliminate ID enumeration vectors.
- **Correlation Disclaimer:** A username matching across multiple platforms is a candidate discovery, never conclusive proof of common identity. Analysts must manually verify identity links.

For full security policy and vulnerability disclosure instructions, see [SECURITY.md](SECURITY.md).

---

## 19. Known Limitations & Roadmap

- **Soft-404 Detection:** Some web platforms return HTTP 200 responses with custom HTML error pages. OpenTrace uses content pattern heuristics to catch these, but platforms frequently alter their markup.
- **Public IP Throttling:** Cloud providers sharing IP addresses (e.g., shared egress IPs) may experience upstream rate limiting faster than residential IPs.
- **Roadmap:**
  - [x] Interactive force-directed graph visualization of discovered entity clusters.
  - [x] Scheduled recurring investigations with diff alerting.
  - [ ] Webhook notifications upon investigation completion.
  - [ ] Additional scholarly and code registry adapters.

---

## 20. Contributing

We welcome contributions from the open-source and security research community! Please review [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) before opening a pull request or submitting an issue.

---

## 21. License

OpenTrace OSINT is open-source software licensed under the [MIT License](LICENSE).
