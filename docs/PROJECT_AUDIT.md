# OpenTrace-OSINT — Master Project Audit Report

## 1. Executive Summary

This document presents the complete engineering, architecture, functional, and security audit of the **OpenTrace-OSINT** platform. OpenTrace is an evidence-first, multi-source digital footprint OSINT investigation framework designed for accuracy, provenance tracking, and false-positive elimination.

### Overall Verification Status
- **Architecture Integrity:** Validated (FastAPI Backend + React 18 / Tailwind Frontend + SQLite / In-Memory Persistence + CLI).
- **Automated Test Suite:** 308 tests collected, 308 passed (**100% pass rate**).
- **CI / Static Analysis:** Ruff linting passed, Ruff formatting passed (268 files), MyPy strict typing passed (135 source files), CodeQL security scanning passed with zero open high/critical vulnerabilities.
- **Continuous Integration Status:** Green Check on GitHub Actions across both Linux (Ubuntu 24.04 runner) and Windows platforms.

---

## 2. Architecture & Application Entrypoints

| Entrypoint Component | Source Path | Transport / Technology | Operational Status |
| :--- | :--- | :--- | :--- |
| **REST API Server** | `src/opentrace/api/app.py` | FastAPI / Uvicorn (ASGI) | Operational (`/api/v1/*`) |
| **CLI Tool** | `src/opentrace/cli/main.py` | Typer / Rich CLI | Operational (`opentrace investigate`) |
| **Web Dashboard** | `frontend/src/App.tsx` | React 18, Vite, Tailwind CSS | Operational (Build size: 345KB JS) |
| **Desktop Shell** | `src-tauri/` | Tauri 2.0 (Rust + Webview) | Architecture ready |
| **Orchestration Core** | `src/opentrace/core/orchestrator.py` | Asyncio Task Pipeline | Operational |
| **Direct Search Engine** | `src/opentrace/core/direct_search.py` | Safe URL Templating | Operational (100 curated sources) |
| **Safe Web Crawler** | `src/opentrace/core/crawler.py` | HTTPX / Asyncio / Robots parser | Operational (SSRF-hardened) |

---

## 3. Subsystem Breakdown & Audited Components

### 3.1 Investigation Orchestration & Normalization
- **Path:** `src/opentrace/core/orchestrator.py`, `src/opentrace/core/normalization.py`
- **Capabilities:**
  - Multi-target input normalization (stripping RFC 5321 delimiters, URI scheme sanitization, E.164 phone parsing).
  - Target-type modality deduction (`email`, `username`, `phone`, `ip`, `web`, `name`, `exif`).
  - Provider selection avoiding inappropriate modality dispatch (e.g. email local-part is never inferred as a username).
  - Provenance recording: every observation stores source URL, retrieved timestamp, HTTP status, and evidence hash.

### 3.2 False-Positive Elimination & Heuristic Guardrails
- **Path:** `src/opentrace/core/html_extractor.py`
- **Guards Verified:**
  - Anti-bot / CAPTCHA challenge detection (Cloudflare Turnstile, PerimeterX, Google reCAPTCHA, DataDome).
  - Directory landing page detection (rejecting generic `/users`, `/home`, `/explore` paths).
  - Generic platform description boilerplate rejection (discarding generic descriptions like "A computer science portal for geeks").
  - Unauthenticated generic page title rejection.

### 3.3 Curated Direct Search Catalog & P0 Integrations
- **Path:** `src/opentrace/core/direct_search.py`, `sources/curated_100_sources.csv`
- **Coverage:** 100 curated sources classified strictly into P0 (14), P1 (62), P2 (23), and Rejected (1).
- **Reject Policy:** Row 31 (Holehe) marked as Rejected to prevent account recovery notifications and credential abuse.
- **P0 Modules Operational:**
  - `email.xposedornot`: Safe public breach metadata query only.
  - `name.openalex`: Scholarly literature author search.
  - `name.wikidata`: SPARQL entity disambiguation.
  - `web.wayback_cdx`: Historical snapshot indexing.
  - `web.common_crawl_index`: Web archive records.
  - `email.rdap_domain`: Domain ownership verification.
  - `email.cert_transparency`: crt.sh subdomains and certificate tracking.
  - `phone.libphonenumber`: Local carrier/region metadata.
  - `exif.exiftool`: Local metadata extraction.

### 3.4 Safe Bounded Web Crawler
- **Path:** `src/opentrace/core/crawler.py`
- **Security Boundaries:**
  - Strict SSRF check before initial request and on every hop/redirect.
  - Robots.txt compliance parser with per-host caching.
  - Rate limiting (1 second cooldown per host).
  - 2MB max response streaming cap to prevent memory exhaustion DoS.
  - Public document reference extraction (`.pdf`, `.docx`, `.xlsx`, `.pptx`).

---

## 4. Code Hygiene & Maintenance Findings

- **TODOs:** 0 unaddressed code placeholders.
- **FIXMEs:** 0 remaining broken markers.
- **Hardcoded Mock Findings:** 0 in production runtime. Mock adapters are strictly isolated to `tests/unit/`.
- **Typing Integrity:** Strict MyPy checks passing across all 135 source files with 0 type errors.
- **Formatting:** Ruff format check passing across 268 files with 0 unformatted blocks.
