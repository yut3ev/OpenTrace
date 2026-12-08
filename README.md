<p align="center">
  <img src="docs/assets/opentrace-banner.png" alt="OpenTrace OSINT Pacman trace logo" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/yut3ev/OpenTrace-OSINT/actions/workflows/ci.yml"><img src="https://github.com/yut3ev/OpenTrace-OSINT/actions/workflows/ci.yml/badge.svg" alt="CI Pipeline" /></a>
  <img src="https://img.shields.io/badge/adapters-1%2C288-blue.svg" alt="1,288 registered adapters" />
  <img src="https://img.shields.io/badge/threat--intel--directory-148%20sources-teal.svg" alt="148 indexed threat-intel sources" />
  <img src="https://img.shields.io/badge/Python-3.11%2B-blue.svg" alt="Python 3.11+" />
  <img src="https://img.shields.io/badge/React-18.3%2B-61DAFB.svg?logo=react" alt="React 18" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-yellow.svg" alt="License: MIT" /></a>
</p>

<p align="center">
  <img src="docs/assets/opentrace-pac-trace.gif" alt="OpenTrace OSINT Pac-Trace animation collecting public signals" width="100%" />
</p>

<p align="center">
  <a href="docs/assets/opentrace-pac-trace.mp4">Watch the 17-second Pac-Trace video with sound (MP4)</a> ·
  <a href="docs/assets/opentrace-pac-trace-audio.m4a">Listen to/download the soundtrack (M4A)</a><br />
  <a href="docs/assets/opentrace-pac-game.html">Download the interactive Pac-Trace game (HTML)</a> · Open locally; click or press any key to start, and press M to mute.
</p>

---

## 1. Overview

**OpenTrace OSINT** is a self-hosted, evidence-first platform for investigating public digital footprints. It searches usernames, email addresses, phone metadata, names, domains, IP addresses, public Telegram content, and breach-exposure metadata using lawful public sources.

The core platform has no mandatory paid API dependency. Findings include source details and SHA-256 evidence provenance; optional integrations may require provider credentials.

---

## 2. Key Features

- **Broad public-source discovery** across social, developer, gaming, scholarly, infrastructure, and other public sources.
- **Evidence-led investigations** with source attribution, timestamps, confidence, and integrity hashes.
- **Unified dossiers** that organize accounts, activity, media, findings, and related entities.
- **Interactive link analysis** to explore relationships and export graphs.
- **Geospatial and Telegram analysis** for supported public data.
- **Structured reports** for common analyst workflows and downstream tools.
- **Privacy and safety controls**, including tenant isolation and outbound URL validation.

---

## 3. Architecture

The web dashboard, CLI, and REST API share the same investigation services, adapter registry, and storage layer.

```mermaid
flowchart TD
    Client["React dashboard / Typer CLI / REST API"]
    Security["Authentication, validation & SSRF protection"]
    Orchestrator["Investigation orchestrator"]
    Scheduler["Bounded concurrency & timeouts"]
    Adapters["Source adapter registry"]
    Storage["SQLite / PostgreSQL / in-memory storage"]
    Export["Reports & evidence exports"]

    Client --> Security --> Orchestrator --> Scheduler --> Adapters
    Adapters --> Storage --> Export
```

---

## 4. Search Coverage & Integrations

The current runtime registry contains **1,288 registered OSINT adapters** (including **1,134** username adapters across **881** canonical username targets, **46** phone, **44** email, **35** web/domain, **34** name/scholar, and **11** IP/infrastructure modules), alongside a **148-source Threat-Intel Directory** (**56** ransomware leak groups + **92** breach channels + **8** infostealer families).

| Target | Examples of supported checks and sources |
|:---|:---|
| **Username (1,134)** | Public profiles across developer, social (X, Instagram, LinkedIn, Discord, TikTok), community, gaming (Minecraft/Mojang, Modrinth, Speedrun.com, Monkeytype, Scratch, Codewars, AniList), and creative platforms; WhatsMyName, Sherlock, Maigret (with opt-in 137+ NSFW catalog), Blackbird, GoSearch, Username Permutator & Immutable User-ID Pivot. |
| **Email (44 · 230-Service Engine)** | Native **230-service `email.registration_engine`** (non-intrusive, zero password-reset spam), **Email Avatar Waterfall** (Gravatar/Libravatar/GitHub/Unavatar + reverse-image), **Activity Hours & Timezone Profiler**, **Universal Provider Support** (Gmail · Yahoo · Yandex · Microsoft · iCloud · Proton · Mail.ru), Public Google Calendar, Keybase, Reddit/Dev.to Handle Pivot, DNS (MX/SPF/DMARC/BIMI/MTA-STS/SaaS Stack), OpenPGP/Ubuntu/Mailvelope, GitHub/GitLab/npm/PyPI/ORCID/HN, Wayback, breach metadata & k-anonymity. |
| **Phone (46)** | E.164 normalization, MENA & global ITU carrier/regulator DBs, live DuckDuckGo web/social/PDF/burner-SMS indexing, ENUM E.164 NAPTR DNS, OpenStreetMap & Wikidata org directories, Reddit/HN mentions, multi-directory spam checks, authorized breach metadata (LeakCheck/DeHashed, zero raw dumps), 12-directory Caller-ID matrix, and official BYOK Telecom APIs (Twilio Lookup v2, Vonage Number Insight, AbstractAPI Phone, IPQualityScore, Numverify). |
| **Name & Scholar (26)** | Public biographical, identity, and scholarly indexes such as Wikidata, Wikipedia, Crossref, arXiv, ORCID, OpenAlex, Semantic Scholar, and corporate registries. |
| **Domain / Web (35)** | WHOIS/RDAP, DNS, TLS/JARM & Favicon MurmurHash3 fingerprinting, Certificate Transparency (`crt.sh`), Wayback CDX, cloud bucket exposure, and archive metadata. |
| **IP & Infra (11)** | RDAP, ASN, Reverse DNS, Shodan InternetDB, GreyNoise, Tor exit node checks, and geolocation. |
| **Social Intel & Telegram** | Dedicated **Social Intel** analyzer (Facebook · Instagram · Telegram multi-input search by **Username, Email, Phone, Full Name, or URL** + DuckDuckGo Index, Wikidata Official IDs, Wayback Archive, avatar reverse-search, authenticity scoring & forwarded channels). |
| **Threat-Intel Directory (148)** | Correlation catalog of **56 Ransomware Leak Groups**, **92 Breach Channels**, and **8 Infostealer Families** (metadata-only; raw passwords strictly redacted). |
| **Workbench & Exports** | Maltego-style Interactive Pivot-Canvas Whiteboard, No-Code Custom OSINT Source Builder, Defensive OPSEC Remediation Engine, Media Forensics Lab, and interactive tabbed HTML/JSON/CSV/STIX/GraphML/WARC exports. |

Coverage changes as source definitions and adapters evolve. For current registry metrics, use `GET /api/v1/stats`.

---

## 5. Screenshots

<table>
  <tr>
    <td align="center"><img src="docs/assets/screenshot-landing.webp" alt="OpenTrace landing page" width="100%" /><br /><sub>Landing page</sub></td>
    <td align="center"><img src="docs/assets/screenshot-dashboard.png" alt="OpenTrace investigation dashboard" width="100%" /><br /><sub>Investigation console</sub></td>
    <td align="center"><img src="docs/assets/screenshot-sources.png" alt="OpenTrace source catalog" width="100%" /><br /><sub>Source catalog</sub></td>
  </tr>
</table>

---

## 6. Analyst Workflow

<p align="center">
  <img src="docs/assets/opentrace-pipeline-animated.svg" alt="OpenTrace investigation workflow" width="100%" />
</p>

1. Create an analyst account and open the investigation console.
2. Choose a target type and launch an investigation.
3. Review findings and their source evidence in the dossier.
4. Export a report or relationship graph for follow-up analysis.

---

## 7. Technology & Requirements

| Area | Requirements / components |
|:---|:---|
| Backend | Python 3.11+, FastAPI, Pydantic, Typer |
| Frontend | Node.js 18+, React 18, TypeScript, Vite |
| Storage | SQLite; PostgreSQL and in-memory options |
| Required tooling | Git for checkout |
| Optional | Docker and Docker Compose for containerized setup |

---

## 8. Quick Start, Configuration & Running

### Local installation

```bash
git clone https://github.com/yut3ev/OpenTrace-OSINT.git
cd OpenTrace-OSINT
python -m venv .venv
```

Activate the environment, then install the backend and frontend dependencies:

```bash
# Linux / macOS
source .venv/bin/activate

# Windows PowerShell
.\.venv\Scripts\Activate.ps1

pip install -e ".[dev]"
cd frontend
npm install
cd ..
```

### Configuration and database

Create a local environment file if you need to customize settings:

```bash
cp .env.example .env
```

For a persistent local database, set `OPENTRACE_STORAGE_MODE=sqlite` and optionally `OPENTRACE_SQLITE_PATH`. SQLite migrations are applied at startup. Set a strong `OPENTRACE_JWT_SECRET` before exposing the service; configure `OPENTRACE_CORS_ORIGINS` for the frontend origin. PostgreSQL can be configured with `DATABASE_URL`.

### Run the development services

Start the backend in one terminal:

```bash
uvicorn opentrace.api.app:app --reload --port 8000
```

Start the frontend in another:

```bash
cd frontend
npm run dev
```

Open `http://localhost:5173`. The API is at `http://localhost:8000`, with Swagger UI at `/docs` and ReDoc at `/redoc`.

### Run with Docker Compose

```bash
docker compose up --build -d
```

The frontend is available at `http://localhost:3000` and the API at `http://localhost:8000`. Compose creates a persistent volume for application data.

---

## 9. CLI Examples

```bash
# Search a username across supported sources
opentrace investigate -u octocat

# Search an email or phone number
opentrace investigate -e user@example.com
opentrace investigate -p "+14155552671"

# Combine targets
opentrace investigate -u octocat -e user@example.com

# Inspect available source modules
opentrace sources list

# Validate adapters against offline fixtures
opentrace validate-sources --fixtures

# Export a report
opentrace export <INVESTIGATION_ID> -f html -o report.html
```

Run the built-in verification audit with `python -m opentrace.audit`; use `--format json --output audit-results.json` to save JSON output.

---

## 10. REST API

Protected endpoints accept `Authorization: Bearer <JWT>` or `X-API-Key: <KEY>`.

| Method | Endpoint | Description |
|:---|:---|:---|
| `GET` | `/health` | Service health and version |
| `POST` | `/api/v1/auth/register` | Register an account |
| `POST` | `/api/v1/auth/login` | Authenticate and obtain a JWT |
| `GET` | `/api/v1/auth/me` | Current user profile |
| `POST` | `/api/v1/investigations` | Start an investigation |
| `POST` | `/api/v1/investigations/stream` | Start a streamed investigation |
| `POST` | `/api/v1/investigations/dry-run` | Preview eligible sources and estimated runtime |
| `GET` | `/api/v1/investigations/{id}` | Investigation results and status |
| `GET` | `/api/v1/investigations/{id}/events` | Server-Sent Events stream |
| `POST` | `/api/v1/investigations/{id}/cancel` | Cancel an active investigation |
| `POST` | `/api/v1/investigations/{id}/retry` | Retry eligible failed sources |
| `DELETE` | `/api/v1/investigations/{id}` | Delete an investigation |
| `GET` | `/api/v1/sources` | Search the source registry |
| `PATCH` | `/api/v1/sources/{id}` | Enable or disable a source |
| `GET` | `/api/v1/stats` | Registry and platform metrics |
| `POST` | `/api/v1/telegram/investigate` | Public Telegram lookup |
| `POST` | `/api/v1/breach/search` | Search exposure metadata |
| `GET` / `POST` | `/api/v1/monitoring/targets` | Register or list monitoring targets |
| `GET` / `POST` | `/api/v1/monitoring/budgets` | Read or set source request budgets |
| `GET` | `/api/v1/audit` | Read audit events |
| `POST` | `/api/v1/audit/verify` | Verify audit-log integrity |
| `GET` / `POST` / `DELETE` | `/api/v1/tokens` | Manage personal access tokens |
| `GET` | `/api/v1/health/system-verification` | Run or retrieve system checks |
| `GET` | `/api/v1/investigations/{id}/export` | Export reports and evidence |

Interactive API documentation is available at [`/docs`](http://localhost:8000/docs).

---

## 11. Production Deployment

OpenTrace can be self-hosted with Docker or deployed as a backend service with PostgreSQL. A Render Blueprint is provided in `render.yaml`; review the provider's current storage and plan limits before deployment. Set a production JWT secret, allowed CORS origins, authentication settings, and persistent database configuration in the deployment environment.

---

## 12. Testing & Quality Checks

```bash
# Backend tests
pytest -v
pytest --cov=opentrace --cov-report=term-missing

# Backend style and types
ruff check .
ruff format --check .
mypy src/opentrace

# Frontend checks
cd frontend
npm run lint
npm run build
```

---

## 13. Troubleshooting

- **CORS errors:** Add the frontend origin to `OPENTRACE_CORS_ORIGINS`.
- **Port conflicts:** Change the Uvicorn port with `--port`; start Vite with `npm run dev -- --port 5174`.
- **Rate limiting by public sources:** Lower `OPENTRACE_MAX_CONCURRENCY` and consider increasing `OPENTRACE_DEFAULT_TIMEOUT`.
- **SQLite locked:** Check for multiple processes holding the database and confirm persistent storage is configured as intended.

---

## 14. Security & Responsible Use

Use OpenTrace only for lawful research, authorized security work, digital forensics, and personal privacy reviews. The project is intended for public, permitted sources; it does not perform password cracking, credential stuffing, or paywall/CAPTCHA bypass. A username match is a lead to verify, not proof that two accounts belong to the same person. See [SECURITY.md](SECURITY.md) for vulnerability reporting.

---

## 15. Limitations & Roadmap

- Public services may rate-limit requests or change page structures, which can affect source availability and false-positive filtering.
- The monitoring module provides target configuration, snapshot-comparison, and safe webhook-dispatch primitives. The repository does not include a built-in recurring worker that automatically runs scheduled investigations; schedule execution externally or use a future worker integration.
- **Planned:** Add a built-in recurring worker and analyst-facing controls for monitoring targets.
- **Planned:** Expand scholarly and code-registry source coverage.

---

## 16. Contributing

Contributions are welcome. Review [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) before opening an issue or pull request.

## 17. License

OpenTrace OSINT is licensed under the [MIT License](LICENSE).
