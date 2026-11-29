# OpenTrace OSINT — Confirmed Bug Tracker (Phase 0 Audit)

> **Auditor:** QA Automation & Core Systems Engineer  
> **Date:** 2026-11-29  

---

## Confirmed Functional Defect Log

### BUG-01: Execution Metric Overwrite on Shared Module ID During Multi-Target & Pivot Searches
- **ID:** `BUG-01`
- **Severity:** **HIGH**
- **Affected Component:** `src/opentrace/core/orchestrator.py:318, 341`
- **Technical Explanation:** In `orchestrator.py`, task results are tracked in a dictionary keyed solely by `module_statuses[mod_id] = status_str`. When an investigation contains multiple targets (e.g., username + email), or when recursive pivoting executes the same module for newly discovered entities, subsequent executions overwrite the status and metrics of earlier executions.
- **Reproduction Steps:**
  1. Run an investigation with username `test` and email `test@example.com` where both trigger a shared module (or trigger recursive pivoting).
  2. Inspect `investigation.summary.module_statuses`.
  3. Only the final execution status is preserved; previous execution data is lost.
- **Potential Impact:** Inaccurate investigation reporting, corrupted execution telemetry, loss of audit trail for pivoted discoveries.
- **Recommended Remediation:** Assign each execution a unique `task_id = str(uuid.uuid4())` and key executions by `task_id`, tracking `(task_id, module_id, target, status, duration_ms)`.
- **Required Verification Test:** Test running multi-target and pivoted searches asserting that every task execution is uniquely recorded in `summary.metrics`.

---

### BUG-02: PostgreSQL Connection Pool Starvation Under High Concurrency
- **ID:** `BUG-02`
- **Severity:** **MEDIUM**
- **Affected Component:** `src/opentrace/storage/postgres.py:53-73` (`ThreadedConnectionPool`)
- **Technical Explanation:** `ThreadedConnectionPool` initializes with `min_conn=1, max_conn=10`. When concurrent investigations run across many async coroutines, all 10 connections can be held simultaneously. Calls to `_pool.getconn()` fail immediately with `psycopg2.pool.PoolError: connection pool exhausted` rather than waiting with a timeout.
- **Reproduction Steps:**
  1. Trigger 6 simultaneous investigations on a PostgreSQL instance with concurrency limit 4.
  2. Observe `PoolError` in application logs and HTTP 500 returned to API clients.
- **Potential Impact:** Investigation failures and 500 errors under normal multi-user concurrency.
- **Recommended Remediation:** Implement connection acquisition retry with exponential backoff and timeout, and scale pool maximum to match `OPENTRACE_MAX_CONCURRENCY * 2`.
- **Required Verification Test:** Concurrent load test issuing 12 simultaneous requests against PostgreSQL storage without pool starvation errors.

---

### BUG-03: Silent Vercel SPA Fallback Serving HTML 200 on Unconfigured API Routes
- **ID:** `BUG-03`
- **Severity:** **MEDIUM**
- **Affected Component:** `frontend/src/api/client.ts:11`, `vercel.json:5-10`
- **Technical Explanation:** In `frontend/src/api/client.ts`, `API_BASE` defaults to `import.meta.env.VITE_API_BASE_URL || ""`. If `VITE_API_BASE_URL` is omitted during Vercel build, requests go to `/api/v1/...`. Vercel's rewrite rule `{"source": "/(.*)", "destination": "/index.html"}` serves the HTML index file with status 200. The API client attempts to parse the HTML as JSON and throws `SyntaxError: Unexpected token '<'`, causing silent failure.
- **Reproduction Steps:**
  1. Deploy frontend to Vercel without setting `VITE_API_BASE_URL`.
  2. Open the console tab. All API calls fail with `Unexpected token '<', "<!doctype "... is not valid JSON`.
- **Potential Impact:** Complete frontend failure on Vercel with confusing error messages.
- **Recommended Remediation:**
  1. Add runtime check in frontend displaying a clear banner when `API_BASE` is unconfigured.
  2. Configure Vercel rewrites to proxy `/api/(.*)` to the production Render backend URL.
- **Required Verification Test:** Frontend test verifying graceful error handling when API returns non-JSON responses.

---

### BUG-04: Non-Deterministic Entity IDs Across Correlation Passes
- **ID:** `BUG-04`
- **Severity:** **LOW**
- **Affected Component:** `src/opentrace/core/correlation.py:19`
- **Technical Explanation:** `Entity.id` is generated as `uuid.uuid4().hex[:12]` at extraction time. Running correlation multiple times over identical findings produces completely different entity UUIDs, breaking graph diffing and caching.
- **Recommended Remediation:** Use deterministic entity IDs based on type and normalized value, e.g., `f"{entity_type}:{hashlib.sha256(norm_val.encode()).hexdigest()[:12]}"`.
- **Required Verification Test:** Unit test asserting that extracting entities twice from identical findings yields identical entity IDs.

---

### BUG-05: Non-Atomic Database Operations on Multi-Finding Inserts
- **ID:** `BUG-05`
- **Severity:** **LOW**
- **Affected Component:** `src/opentrace/storage/sqlite.py:64-79`
- **Technical Explanation:** Investigations are stored as single JSON blobs inside SQLite/PostgreSQL. While this avoids partial row writes, individual findings are not normalized into a relational `findings` table, making complex queries over specific findings slow.
- **Recommended Remediation:** Add dedicated indexed relational finding and entity tables in Phase 12 database upgrades.
