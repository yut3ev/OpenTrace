# OpenTrace OSINT — Database & Data Architecture Audit (Phase 0)

> **Auditor:** Principal Database Architect & Data Engineer  
> **Date:** 2026-11-29  

---

## 1. Storage Engines Overview

The system supports two primary database backends:

```mermaid
graph LR
    App[OpenTrace Backend] --> Router{Storage Selection}
    Router -->|OPENTRACE_STORAGE_MODE=sqlite| SQLite[SQLiteStorage: opentrace.db]
    Router -->|OPENTRACE_STORAGE_MODE=postgres| Postgres[PostgreSQLStorage: Threaded Pool]
    Router -->|Testing Default| Memory[MemoryStorage: dict]
```

---

## 2. Relational Schema Architecture

### 2.1 Table: `users`
- `id` (VARCHAR/TEXT PK): UUIDv4 user identifier.
- `email` (VARCHAR/TEXT UNIQUE NOT NULL): Lowercased user email address. Indexed via `idx_users_email`.
- `hashed_password` (TEXT NOT NULL): Salted bcrypt hash (12 rounds).
- `name` (VARCHAR/TEXT NOT NULL): User display name.
- `role` (VARCHAR/TEXT NOT NULL DEFAULT 'user'): Role (`user` or `admin`).
- `is_active` (BOOLEAN/INTEGER NOT NULL DEFAULT 1): Account status flag.
- `preferences` (TEXT NOT NULL DEFAULT '{}'): Serialized JSON object for UI preferences.
- `created_at` / `updated_at` (VARCHAR/TEXT NOT NULL): ISO-8601 UTC timestamps.

### 2.2 Table: `investigations`
- `id` (VARCHAR/TEXT PK): UUIDv4 investigation identifier.
- `user_id` (VARCHAR/TEXT FK -> `users.id` ON DELETE CASCADE): Owner of the investigation.
- `created_at` (VARCHAR/TEXT NOT NULL): ISO-8601 UTC timestamp. Indexed descending.
- `status` (VARCHAR/TEXT): Status string (`running`, `completed`, `failed`, `cancelled`).
- `target_type` (VARCHAR/TEXT): Target indicator type (`username`, `email`, `phone`, `name`, `web`).
- `query` (TEXT): Search query or target value.
- `payload` (TEXT NOT NULL): Complete JSON document storing all findings, entities, edges, and summary.
- Indexes: `idx_inv_user_created (user_id, created_at DESC)`, `idx_inv_created_at (created_at DESC)`.

### 2.3 Table: `password_resets`
- `token_hash` (VARCHAR/TEXT PK): SHA-256 hash of the plain-text reset token.
- `user_id` (VARCHAR/TEXT NOT NULL FK -> `users.id` ON DELETE CASCADE).
- `expires_at` (VARCHAR/TEXT NOT NULL): ISO-8601 UTC expiration timestamp (1 hour TTL).
- `used` (BOOLEAN/INTEGER NOT NULL DEFAULT 0): Single-use consumption flag.

### 2.4 Table: `audit_events`
- `id` (VARCHAR/TEXT PK): UUIDv4 audit event identifier.
- `user_id` (VARCHAR/TEXT): Associated user (nullable for anonymous actions).
- `action` (VARCHAR/TEXT NOT NULL): Event action (`user.login`, `user.registered`, `investigation.created`).
- `ip_address` (VARCHAR/TEXT): Client IP address.
- `created_at` (VARCHAR/TEXT NOT NULL): ISO-8601 timestamp. Indexed: `idx_audit_user_created`.
- `details` (TEXT): JSON details payload.

---

## 3. Migration Runner Evaluation

- **SQLite:** Managed by `src/opentrace/storage/migrations/runner.py`. Tracks version in `schema_migrations`. Applies version 1 migrations idempotently.
- **PostgreSQL:** Managed by `src/opentrace/storage/postgres.py:_init_db`. Executes version 1 DDL and logs to `schema_migrations`.
- **Alembic:** An `alembic.ini` file exists in the repository root, but application startup currently uses the custom programmatic migration runner rather than alembic CLI.

---

## 4. Database Risks & Optimization Opportunities

1. **Blob Storage vs Normalized Findings:** Storing the entire investigation result (including 100+ finding dictionaries) as a single JSON blob in `payload` simplifies schema evolution but prevents fast SQL-level aggregation (e.g. querying all investigations that found a specific domain).
2. **Missing Token Revocation Table:** No denylist table exists to revoke JWT tokens before their expiration.
3. **Database Backup Procedure:** Render free PostgreSQL databases must be backed up externally before applying destructive schema alterations.
