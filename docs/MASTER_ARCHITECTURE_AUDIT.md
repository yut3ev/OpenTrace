# OpenTrace OSINT — Master Architecture Audit (Phase 0)

> **Auditor:** Principal Software Architect & Application Security Engineer  
> **Repository:** https://github.com/yut3ev/OpenTrace-OSINT  
> **Status:** Phase 0 Complete — Audit Only (No application modifications)  
> **Date:** 2026-11-29  

---

## 1. System Overview & Architecture Topology

OpenTrace OSINT is a modular, multi-source digital footprint reconnaissance and evidence-collection platform. It provides unified investigation capabilities across usernames, email addresses, phone-number metadata, public names, and web sources.

```mermaid
graph TD
    User([Investigator / Analyst]) -->|Web Browser| Frontend[React 18 + Vite SPA]
    User -->|CLI Command| CLI[Typer + Rich CLI]
    Frontend -->|HTTPS REST & SSE| API[FastAPI Application Gateway]
    CLI -->|In-Process / Direct| CoreEngine[Investigation Orchestrator]
    API -->|Async Dispatch| CoreEngine
    CoreEngine -->|Rate-Limited Queue| Scheduler[BoundedScheduler]
    Scheduler -->|Async HTTP| Adapters[149 Source Adapters]
    Adapters -->|Public Web / APIs| ExtNet[Public Internet Sources]
    CoreEngine -->|Events / Live Status| EventBus[In-Memory Event Bus]
    CoreEngine -->|Correlation & Extraction| IntelGraph[Correlation Engine]
    CoreEngine -->|Persistence| Storage[StorageBackend: SQLite / PostgreSQL]
```

---

## 2. Component Entry Points

### 2.1 Backend ASGI Entry Point
- **Location:** `src/opentrace/api/app.py` -> `app = create_app()`
- **Lifecycle:** Configures FastAPI lifespan, sets up structured logging (`src/opentrace/logging_config.py`), binds CORS middleware, request ID tracking middleware, and registers centralized error handlers.
- **Port Binding:** Configured for Render/Docker dynamic `$PORT` via `CMD ["sh", "-c", "exec uvicorn opentrace.api.app:app --host 0.0.0.0 --port ${PORT:-8000}"]`.

### 2.2 CLI Entry Point
- **Location:** `src/opentrace/cli/main.py` -> `app = typer.Typer(...)`
- **Commands:** `investigate`, `sources`, `health`, `modules`, `history`, `get`, `export`, `delete`, `validate-sources`.
- **Execution Mode:** Runs synchronous or asynchronous workflows directly against `InvestigationOrchestrator` using local SQLite or PostgreSQL.

### 2.3 Frontend Entry Point
- **Location:** `frontend/src/main.tsx` mounting `frontend/src/App.tsx`.
- **State & Routing:** Lightweight tab-based routing (`home`, `console`, `sources`, `features`, `privacy`, `detail`), centralized API client (`frontend/src/api/client.ts`), and localStorage JWT token storage (`opentrace_auth_token`).

---

## 3. API Route Architecture

All production API routes are namespaced under `/api/v1` with root-level healthcheck at `/health`:

| Route Prefix | Router Module | Primary Functions | Auth Mode |
| :--- | :--- | :--- | :--- |
| `/health` | `api/routes/health.py` | Liveness and readiness checks (`/health`, `/health/ready`, `/health/live`) | Public |
| `/api/v1/auth` | `api/routes/auth.py` | Registration, login, logout, profile update, password reset | Public / Bearer |
| `/api/v1/modules` | `api/routes/modules.py` | List registered modules and operational capabilities | Public / Opt Bearer |
| `/api/v1/sources` | `api/routes/sources.py` | Catalog search, category filters, health summary | Public / Opt Bearer |
| `/api/v1/stats` | `api/routes/stats.py` | Aggregated platform metrics and source counts | Public |
| `/api/v1/investigations` | `api/routes/investigations.py` | Create, list, retrieve, delete, retry, cancel investigations, SSE stream | Scoped Bearer |
| `/api/v1/investigations/{id}/export` | `api/routes/exports.py` | JSON, CSV, HTML report export with ownership validation | Scoped Bearer |

---

## 4. Investigation Lifecycle & Execution Pipeline

```mermaid
sequenceDiagram
    participant C as Client (UI / CLI)
    participant O as InvestigationOrchestrator
    participant S as BoundedScheduler
    participant M as Source Modules (149)
    participant G as Correlation Engine
    participant DB as Storage (SQLite/PostgreSQL)

    C->>O: POST /investigations (targets, modules, options)
    O->>O: Normalize targets (username, email, phone, name)
    O->>DB: Save initial record (Status: RUNNING)
    O->>S: Dispatch tasks with concurrency & per-host bounds
    par Concurrent Execution
        S->>M: run(target, context)
        M->>M: HTTP request, soft-404 check, evidence hash
        M-->>S: Raw findings list
    end
    S-->>O: Aggregated module findings
    O->>G: Extract entities & build graph edges
    O->>O: Deduplicate findings & compute metrics
    O->>DB: Save final investigation record (Status: COMPLETED)
    O-->>C: InvestigationResponse (Findings, Entities, Edges, Summary)
```

1. **Input Normalization:** Strict validation via `src/opentrace/core/normalization.py`. E.164 phone formatting, email lowercasing/trimming, username regex filtering, and URL parsing.
2. **Scheduling & Throttling:** `BoundedScheduler` (`src/opentrace/core/scheduler.py`) enforces both global concurrency limit (`OPENTRACE_MAX_CONCURRENCY`, default 5) and per-host concurrency (`OPENTRACE_PER_HOST_CONCURRENCY`, default 2).
3. **Execution & Evidence Extraction:** Each adapter makes bounded HTTP requests, parses HTML/JSON, extracts profile attributes, and computes cryptographic hash.
4. **Correlation & Pivoting:** Discovered entities (emails, usernames, platforms) are converted to nodes and candidate edges in `src/opentrace/core/correlation.py`. Optional recursive pivoting searches newly discovered emails/usernames up to `max_pivot_depth`.
5. **Persistence & Streaming:** Results are written transactionally to storage and published via `EventBus` to active SSE clients.

---

## 5. Storage & Database Architecture

The platform supports dual storage backends conforming to `StorageBackend` (`src/opentrace/storage/interface.py`):
1. **SQLite (`src/opentrace/storage/sqlite.py`):** Used for local CLI and single-process development. Enforces `PRAGMA foreign_keys = ON;`.
2. **PostgreSQL (`src/opentrace/storage/postgres.py`):** Used for multi-user production deployments on Render/Railway/Fly.io. Implements `ThreadedConnectionPool` (pool size 1-10) with automatic SSL mode enforcement (`sslmode=require`).
3. **In-Memory (`src/opentrace/storage/memory.py`):** Used for ephemeral testing.

Both engines enforce multi-tenant user isolation: queries require matching `user_id` unless the record was created in unauthenticated guest mode. Cross-tenant access attempts return HTTP 404 to prevent ID enumeration.

---

## 6. Authentication & Security Architecture

1. **Password Security:** Salted bcrypt hashing with 12 rounds (`src/opentrace/core/auth.py`).
2. **Token Management:** Signed JWT access tokens (HS256) containing `sub` (user_id), `email`, `role`, `iat`, and `exp`.
3. **Tenant Scoping:** Routes depend on `get_investigation_user` (`src/opentrace/api/dependencies.py`). When `OPENTRACE_REQUIRE_AUTH=true`, requests without valid Bearer tokens are rejected with 401.
4. **Export Hardening:** Report downloads require `Authorization: Bearer <TOKEN>` header, eliminating token leakage in URLs. CSV reports sanitize spreadsheet formula characters (`=`, `+`, `-`, `@`, `	`, ``). HTML reports apply strict CSP rules.
