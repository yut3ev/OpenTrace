# OpenTrace OSINT — Security Findings & Vulnerability Audit (Phase 0)

> **Auditor:** Application Security Engineer & DevSecOps Lead  
> **Date:** 2026-11-29  
> **Classification:** Confidential / Audit Report  

---

## Summary of Findings

| ID | Severity | Category | Component | Status |
| :--- | :--- | :--- | :--- | :--- |
| **SEC-01** | **CRITICAL** | Authentication | Password Reset Token Exposure & User Enumeration | **RESOLVED & VERIFIED (M1)** |
| **SEC-02** | **HIGH** | Cryptography / Config | Hardcoded Insecure JWT Secret Without Production Enforcement | **RESOLVED & VERIFIED (M1)** |
| **SEC-03** | **HIGH** | Authentication / Middleware | API Key Middleware Breaks JWT Bearer Authentication | **RESOLVED & VERIFIED (M1)** |
| **SEC-04** | **HIGH** | Network Security / SSRF | SSRF Protection Unenforced on Adapter Requests & Redirects | **RESOLVED & VERIFIED (M1)** |
| **SEC-05** | **MEDIUM** | Evidence Integrity | Truncated SHA-256 and Hashing of Summaries Instead of Artifacts | Scheduled (M3) |
| **SEC-06** | **MEDIUM** | Rate Limiting | Ephemeral In-Memory Rate Limiter Subject to Cluster Bypass | Scheduled (M5) |
| **SEC-07** | **LOW** | Session Security | Missing JWT Invalidation / Denylist on User Logout | Scheduled (M2) |
| **SEC-08** | **LOW** | Frontend Security | Missing Content Security Policy on Development Server | Scheduled (M2) |

---

## Detailed Vulnerability Reports

### SEC-01: Password Reset Token Exposure in Public API Response & User Enumeration
- **ID:** `SEC-01`
- **Severity:** **CRITICAL** (CVSS 9.8)
- **Affected Component:** `src/opentrace/api/routes/auth.py:246-274` (`forgot_password`)
- **Technical Explanation:** In `forgot_password`, if an email matches an existing user account, the plain-text reset token is returned directly in the JSON response payload (`resp["reset_token"] = token`). Furthermore, if the email does not exist, `reset_token` is absent from the response.
- **Reproduction Steps:**
  1. Send `POST /api/v1/auth/forgot-password` with `{"email": "admin@example.com"}`.
  2. Inspect HTTP response body. If the account exists, the response contains `{"message": "...", "reset_token": "..."}`.
  3. Send `POST /api/v1/auth/reset-password` with `{"token": "<LEAKED_TOKEN>", "new_password": "AttackerPassword123!"}`.
  4. Account password is changed immediately without access to the user's email inbox.
- **Potential Impact:** Complete account takeover of any user or administrator account by unauthenticated remote attackers. 100% reliable user enumeration.
- **Recommended Remediation:**
  1. Remove `resp["reset_token"] = token` completely from the API response.
  2. Return a constant generic response for all emails: `{"message": "If this email address is registered, password reset instructions have been sent."}`.
  3. Send reset tokens out-of-band via email service (or log securely to local console only when in development debug mode).
- **Required Verification Test:** Automated test sending forgot-password request for existing and non-existing accounts, verifying identical response structures and zero token leakage in the response body.

---

### SEC-02: Hardcoded Insecure Default JWT Secret Without Production Gate
- **ID:** `SEC-02`
- **Severity:** **HIGH** (CVSS 8.5)
- **Affected Component:** `src/opentrace/config.py:41, 116-120` (`jwt_secret`)
- **Technical Explanation:** The application default for `jwt_secret` is hardcoded as `"opentrace-insecure-dev-secret-change-in-production"`. When `OPENTRACE_REQUIRE_AUTH=true` is set or the app runs in production, there is no validation check ensuring the secret was changed.
- **Reproduction Steps:**
  1. Deploy with `OPENTRACE_REQUIRE_AUTH=true` without explicitly passing `OPENTRACE_JWT_SECRET`.
  2. Generate a forged JWT token using python `jwt.encode({"sub": "admin-uuid", "role": "admin", "exp": 9999999999}, "opentrace-insecure-dev-secret-change-in-production", algorithm="HS256")`.
  3. Send requests with `Authorization: Bearer <FORGED_TOKEN>`. The backend accepts the token with full administrative privileges.
- **Potential Impact:** Full authentication bypass and administrative privilege escalation.
- **Recommended Remediation:** Fail closed at application startup if `require_auth=True` or `ENVIRONMENT=production` and `jwt_secret` equals the default value or is shorter than 32 high-entropy characters.
- **Required Verification Test:** Unit test asserting that initializing `Settings` in production/require-auth mode with the default secret raises a configuration validation error.

---

### SEC-03: API Key Middleware Intercepts and Breaks Valid JWT Bearer Tokens
- **ID:** `SEC-03`
- **Severity:** **HIGH** (CVSS 7.5)
- **Affected Component:** `src/opentrace/api/app.py:93-108` (`api_key_auth_middleware`)
- **Technical Explanation:** When `OPENTRACE_API_KEY` is configured, the HTTP middleware checks `Authorization: Bearer ...`. If provided, it assumes the token is an API key (`provided_key = auth_header[7:].strip()`). When a logged-in user sends a valid JWT token, the middleware compares `jwt_token != settings.api_key` and immediately rejects the request with HTTP 401 Unauthorized before route dependencies can process the JWT.
- **Reproduction Steps:**
  1. Set `OPENTRACE_API_KEY=secret-api-key`.
  2. Authenticate as a user via `POST /api/v1/auth/login` to obtain a JWT token.
  3. Send `GET /api/v1/investigations` with `Authorization: Bearer <JWT_TOKEN>`.
  4. Middleware returns `401 {"error": "Unauthorized: invalid or missing API key"}`.
- **Potential Impact:** Complete breakage of web dashboard and user sessions whenever an API key is configured for automation.
- **Recommended Remediation:** Separate API key authentication from JWT Bearer authentication. Restrict API key lookup to `X-API-Key` header, or verify if the Bearer token decodes as a valid JWT before rejecting as an invalid API key.
- **Required Verification Test:** Integration test verifying that with both `OPENTRACE_API_KEY` and `OPENTRACE_REQUIRE_AUTH` enabled, both API keys (via `X-API-Key`) and JWT tokens (via `Bearer`) can successfully authenticate.

---

### SEC-04: Anti-SSRF Validation Not Enforced on Module Requests and Open Redirects
- **ID:** `SEC-04`
- **Severity:** **HIGH** (CVSS 7.9)
- **Affected Component:** `src/opentrace/core/ssrf.py:57-75`, `src/opentrace/modules/base.py:212-215`
- **Technical Explanation:** While `validate_safe_url` exists in `src/opentrace/core/ssrf.py`, it is not invoked by `BaseUsernameAdapter` or module HTTP request loops. Furthermore, `httpx.AsyncClient(follow_redirects=True)` follows redirects automatically without validating the destination host against private IP ranges (`127.0.0.1`, `10.0.0.0/8`, `169.254.169.254`).
- **Reproduction Steps:**
  1. Target URL or platform redirects with `302 Found` to `http://169.254.169.254/latest/meta-data/` or internal admin endpoints.
  2. `httpx.AsyncClient` follows the redirect and captures the response body into evidence data.
- **Potential Impact:** Server-Side Request Forgery into cloud metadata services (AWS/GCP/Azure) and internal local microservices.
- **Recommended Remediation:**
  1. Enforce `validate_safe_url(url)` before every request.
  2. Implement custom HTTP transport or event hooks in `httpx` to re-validate destination IP addresses on every redirect hop before establishing connections.
- **Required Verification Test:** Integration test simulating an HTTP 302 redirect to `http://127.0.0.1:8000` and `http://169.254.169.254`, asserting that the client rejects the connection with an SSRF validation error.

---

### SEC-05: Evidence Provenance Uses Truncated Hashes and Summary Strings Rather Than Artifact Bytes
- **ID:** `SEC-05`
- **Severity:** **MEDIUM** (CVSS 5.3)
- **Affected Component:** `src/opentrace/core/evidence.py:10-18` (`compute_evidence_hash`)
- **Technical Explanation:** The evidence hashing function hashes `f"{source_url}|{status_code}|{summary or ''}"` and truncates the SHA-256 digest to 16 characters (`[:16]`). Truncating to 64 bits reduces collision resistance drastically. More critically, hashing a metadata string does not verify the integrity of the underlying collected artifact bytes (HTML/JSON).
- **Potential Impact:** Investigators cannot prove cryptographic provenance of raw evidence in forensic or legal contexts. Collision risk across large investigation sets.
- **Recommended Remediation:**
  1. Retain full 64-character (256-bit) SHA-256 digests.
  2. Distinguish `artifact_hash` (computed directly over raw HTTP response bytes) from `metadata_hash`.
- **Required Verification Test:** Unit test verifying full 64-character hex digests and byte-level artifact hash verification.

---

### SEC-06: Ephemeral In-Memory Rate Limiter Vulnerable to Multi-Worker Clustering
- **ID:** `SEC-06`
- **Severity:** **MEDIUM** (CVSS 4.8)
- **Affected Component:** `src/opentrace/core/auth.py:106-128` (`AuthRateLimiter`)
- **Technical Explanation:** The auth rate limiter uses in-memory dictionary `_attempts`. In multi-process production deployments (e.g. Uvicorn with multiple workers or multiple container instances on Render), rate-limit state is not shared, allowing attackers to multiply brute-force attempts across workers.
- **Recommended Remediation:** Provide database-backed or Redis-backed sliding window rate limiting when running in multi-worker production mode.

---

### SEC-07: Missing JWT Invalidation / Session Denylist on User Logout
- **ID:** `SEC-07`
- **Severity:** **LOW** (CVSS 3.7)
- **Affected Component:** `src/opentrace/api/routes/auth.py:157-174` (`logout`)
- **Technical Explanation:** The `/logout` endpoint merely writes an audit log event and returns `{"logged_out": True}`. Because JWTs are stateless and no token denylist or `jti` invalidation exists, the token remains cryptographically valid until its expiration time (up to 7 days).
- **Recommended Remediation:** Implement a lightweight token denylist table (`revoked_tokens`) with automated expiration pruning.

---

### SEC-08: Missing Content Security Policy on Development Server
- **ID:** `SEC-08`
- **Severity:** **LOW** (CVSS 3.1)
- **Affected Component:** `frontend/vite.config.ts`
- **Technical Explanation:** While production `vercel.json` defines strict security headers, the Vite development configuration does not set CSP headers.
- **Recommended Remediation:** Add security headers plugin to Vite dev configuration.
