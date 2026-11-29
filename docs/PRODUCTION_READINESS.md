# Production Readiness Assessment

**Branch:** `feature/verified-integrated-platform`

---

## 1. Readiness Gates Status

| Gate | Command | Result | Status |
| :--- | :--- | :--- | :--- |
| **Mypy Strict Typing** | `python -m mypy --config-file pyproject.toml src/opentrace` | 0 issues across 109 source files | **PASS** |
| **Ruff Linter** | `python -m ruff check src` | All checks passed | **PASS** |
| **Frontend Build** | `cd frontend && npm run build` | `tsc -b && vite build` built in 2.50s | **PASS** |
| **Database Migrations** | `run_migrations()` v1 + v2 | Non-destructive, idempotent | **PASS** |
| **Security Config Validation** | `validate_security_configuration()` | Fails closed on insecure JWT in production | **PASS** |
| **Tauri Desktop Build** | `where.exe cargo rustc` | Rust toolchain not installed on host | **EXT_REQ** |

---

## 2. Environment Variables Reference

| Variable | Required in Prod | Description |
| :--- | :--- | :--- |
| `OPENTRACE_ENV` | Yes (`production`) | Enables strict production security checks |
| `OPENTRACE_JWT_SECRET` | Yes (>=32 chars) | High-entropy HS256 signing secret |
| `OPENTRACE_REQUIRE_AUTH` | Recommended (`true`) | Enforces JWT/API key auth on protected API routes |
| `DATABASE_URL` | Yes (Render/Cloud) | PostgreSQL connection string (enforces `sslmode=require` on non-local hosts) |
| `OPENTRACE_STORAGE_MODE` | Optional | `postgres`, `sqlite`, or `memory` |
| `OPENTRACE_CORS_ORIGINS` | Yes | Comma-separated allowed frontend origins |
| `OLLAMA_HOST` | Optional | Must be loopback (`127.0.0.1` / `localhost`) unless `OPENTRACE_ALLOW_REMOTE_OLLAMA=true` |

---

## 3. Backup & Recovery Procedures
- **PostgreSQL (Production)**: Use managed snapshots / `pg_dump "$DATABASE_URL" > backup.sql` prior to schema upgrades. Schema migrations (`v1`, `v2`) are non-destructive (`CREATE TABLE IF NOT EXISTS`).
- **SQLite (Local / CLI)**: Copy `opentrace.db` safely using `sqlite3 opentrace.db ".backup backup.db"`.
- **Evidence Vault**: Back up the evidence directory alongside the database to preserve raw artifact hashes.
