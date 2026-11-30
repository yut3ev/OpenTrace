# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - 2026-11-30

### Added
- **Automated Verification Engine (`opentrace.audit`):** Added `python -m opentrace.audit` supporting `--all`, `--backend`, `--sources`, `--security`, `--db`, `--frontend`, and JSON/Markdown export.
- **System Health & Verification Page:** Live audit view in frontend with 8 architectural pillars and 4 top metric cards.
- **Controlled Public Crawler (`core.crawler`):** Bounded web crawler with robots.txt parser, host rate limiting, 2MB size cap, and public document discovery (`.pdf`, `.docx`).
- **Curated 100-Source Catalog (`core.direct_search`):** Ingested and categorized 100 curated sources across P0, P1, P2, and ethical reject policies.
- **XposedOrNot Integration (`modules.email.xposedornot`):** Zero-cost P0 breach metadata analysis without credential retention.

### Security
- **CodeQL Alert Remediations:** Resolved alerts #10, #12, #19, #20, and #21 (eliminated API key dataflow into evidence hashes, enforced TLS 1.2+ minimums, and replaced substring URL checks with exact host matching).
- **FastAPI python-multipart Dependency:** Added `python-multipart` to prevent form/file upload runtime errors.
- **PyCryptodome Typing:** Configured MyPy strict overrides and explicit string casting for Keccak-512 hex returns.

### CI/CD
- **Independent CI Matrix:** Refactored GitHub Actions pipeline into 5 parallel independent jobs (Lint, MyPy, Pytest, Audit, and Frontend) to prevent failures from masking test results.

---

## [Unreleased] - Milestone 1: Critical Security Remediations

### Security
- **SEC-01 (Password Reset Protection):** Eliminated plaintext password reset token leakage in `/api/v1/auth/forgot-password` response. Enforced identical constant response messages to prevent account enumeration oracle.
- **SEC-02 (JWT Secret Production Gate):** Added startup validation failing closed with `ConfigurationError` when running in production mode (`ENVIRONMENT=production`) with the default insecure JWT secret or secrets shorter than 32 characters.
- **SEC-03 (Authentication Disambiguation):** Completely separated JWT Bearer token authentication from API key authentication. Added dedicated `X-API-Key` header support while preserving legacy `Bearer <API_KEY>` for automation scripts and allowing concurrent JWT-authenticated frontend users.
- **SEC-04 (SSRF Egress Guard):** Integrated `create_safe_client` and `validate_safe_url` into all outbound HTTP adapter requests and redirect hops. Added active blocking of cloud metadata endpoints (`169.254.169.254`), private IP subnets, loopbacks, internal host suffixes, and 5MB response size limits.

### Testing
- Added 15 new security regression tests (`tests/unit/test_security_config.py`, `tests/unit/test_api_key_jwt_auth.py`, `tests/unit/test_ssrf_protection.py`, and updated `test_auth.py`). All 158 tests passing.

---

## [0.1.0] - 2026-10-16

### Initial Release — Multi-Source OSINT Search Platform

#### Core Engine & Multi-Target Architecture
- **Multi-Target OSINT Search Engine:** Supports searching across 5 distinct target modalities:
  - **Username:** Queries across social media, developer ecosystems, gaming networks, blogging platforms, design forums, and communities.
  - **Email:** Queries authorized DNS records (MX, SPF, DMARC), Gravatar, GitHub commits search, and format validity checks.
  - **Phone:** E.164 normalization, carrier and geographical metadata derivation, and country calling code lookup.
  - **Name:** DuckDuckGo HTML scraping, Wikipedia entity search, and GitHub user registry lookup.
  - **Web:** Multi-engine passive discovery across DuckDuckGo, Wikipedia, and public registry indexes.
- **Bounded Concurrency & Egress Controls:**
  - Configurable global concurrency (`OPENTRACE_MAX_CONCURRENCY`) and per-host concurrency caps (`OPENTRACE_PER_HOST_CONCURRENCY`).
  - Strict Anti-SSRF validation (`src/opentrace/core/ssrf.py`) blocking private IP subnets, loopback, link-local, and cloud metadata hostnames.
  - Polite crawling mechanisms with customizable `User-Agent` and respect for HTTP 429 rate limit responses.
- **Adapter Registry:**
  - Standardized BaseAdapter interface with typed findings, confidence scoring, evidence provenance, and conservative status categorization (`found`, `not_found`, `rate_limited`, `error`, `unsupported`).
  - Total of 149 fully implemented and registered free source adapters.

#### Web Platform & REST API
- **FastAPI Application:**
  - Asynchronous endpoints for investigations (`/api/v1/investigations`), targets, findings, event streams, and metrics.
  - Strict request validation using Pydantic models.
  - OpenAPI and Swagger documentation auto-generated at `/api/docs`.
- **User Authentication & Tenant Isolation:**
  - JWT-based authentication (`/api/v1/auth/login`, `/api/v1/auth/register`, `/api/v1/auth/me`).
  - Passwords hashed with `bcrypt` (12 salt rounds).
  - Anti-brute-force login rate limiting with sliding window.
  - Cryptographically secure password reset flow (`secrets.token_urlsafe(32)` hashed with SHA-256).
  - Strict user-level investigation isolation: cross-tenant access returns HTTP 404 to prevent resource enumeration.
- **Storage Subsystems:**
  - Pluggable storage architecture: SQLite persistence (`OPENTRACE_STORAGE_MODE=sqlite`) with foreign key cascades and versioned migrations, and high-performance in-memory storage (`OPENTRACE_STORAGE_MODE=memory`).
- **Reporting & Exporting:**
  - Structured exports in JSON, CSV, and self-contained HTML report formats.
  - Mitigation against CSV formula injection (escaping leading `=`, `+`, `-`, `@`).

#### Frontend User Interface
- **Modern React 18 + TypeScript + Vite Dashboard:**
  - Responsive, dark-themed cyber UI built with Tailwind CSS and Lucide React icons.
  - Dedicated pages for Search Console, Active Investigation Monitoring, Multi-format Findings Browser, Sources Catalog, System Settings, and User Authentication.
  - Real-time investigation progress tracking with reactive polling and error recovery.
  - Client-side export triggers and filter controls (by source, category, confidence).

#### CLI & Automation
- **Python CLI Tooling:**
  - Command-line interface (`opentrace`) supporting headless investigation execution, target querying, and local report generation.
  - Machine-readable JSON output mode for CI/CD and automated pipeline integrations.

#### Testing & CI/CD
- **Comprehensive Automated Test Suite:**
  - 136 unit, integration, and API tests executed via `pytest`.
  - 100% mocked network and DNS interactions for reproducible offline testing.
  - Strict type verification with `mypy` across all 82 source files.
  - Python linting and formatting enforced with `ruff`.
  - Frontend TypeScript validation and build verification with `npm run build`.
- **Containerization & Deployment:**
  - Multi-stage Dockerfile and Docker Compose configurations for seamless local or cloud deployment.
  - GitHub Actions CI workflow covering linting, type checks, and tests across Python and Node.js runtimes.
