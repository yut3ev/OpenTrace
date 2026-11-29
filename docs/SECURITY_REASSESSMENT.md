# Security Reassessment Report

**Branch:** `feature/verified-integrated-platform`  
**Audit Date:** 2026-11-29  

---

## 1. Milestone 1 Security Controls Verification (SEC-01 to SEC-04)

| ID | Control | Status | Verification Evidence |
| :--- | :--- | :--- | :--- |
| **SEC-01** | Password Reset Token Leakage & Enumeration | **Verified Intact** | Single-use hashed reset tokens; no token exposed in public API responses |
| **SEC-02** | Insecure JWT Secret Rejection in Production | **Verified Intact** | `validate_security_configuration` raises `ConfigurationError` in production with default/short secrets |
| **SEC-03** | JWT / API Key Middleware Separation | **Verified Intact** | Dedicated `X-API-Key` vs `Bearer <JWT>` handling in `app.py` |
| **SEC-04** | Anti-SSRF Egress Guard | **Verified Intact** | `validate_safe_url` & `create_safe_client` block `169.254.169.254`, `127.0.0.1`, private subnets |

---

## 2. Phase 2 Audit Findings & Phase 4 Remediations

During the independent audit of the newly integrated subsystems, **5 concrete security and tenant-isolation defects** were identified and fixed:

1. **Local AI Endpoint Restriction (`src/opentrace/core/ai_analyst.py`)**
   - *Defect*: `LocalAIAnalyst` accepted any URL via `OLLAMA_HOST` or `host` without restricting to local loopback, risking intelligence exfiltration.
   - *Fix*: Enforced loopback hostname allowlist (`127.0.0.1`, `localhost`, `::1`) unless `OPENTRACE_ALLOW_REMOTE_OLLAMA=true` is explicitly set.
   - *Regression Test*: `test_security_regressions_phase4` verifies `ValidationError` on `https://evil.example.com:11434`.

2. **Missing Authorization on GEOINT Routes (`src/opentrace/api/routes/geoint.py`)**
   - *Defect*: `/api/v1/geoint/exif`, `/satellite`, and `/contradictions` lacked `Depends(get_investigation_user)`.
   - *Fix*: Enforced `get_investigation_user` on all 3 endpoints.
   - *Regression Test*: Verified `401 Unauthorized` when `OPENTRACE_REQUIRE_AUTH=true`.

3. **Missing Authorization & Webhook SSRF on Monitoring Routes (`src/opentrace/api/routes/monitoring.py`)**
   - *Defect*: `/api/v1/monitoring/*` lacked `Depends(get_investigation_user)`, and `alert_webhook_url` lacked SSRF validation at registration time.
   - *Fix*: Added `get_investigation_user` to all 4 routes and `validate_safe_url()` on `alert_webhook_url`.
   - *Regression Test*: Verified `401` unauthenticated and `400` on `http://169.254.169.254/latest`.

4. **User Ownership Key Mismatch in CTI Routes (`src/opentrace/api/routes/cti.py`)**
   - *Defect*: Used `user["user_id"]` instead of `user["id"]`, causing `KeyError` for authenticated users.
   - *Fix*: Corrected to `user.get("id")`.

5. **Auth Bypass & Broken Tenant Isolation in Case Management (`src/opentrace/api/routes/cases.py`)**
   - *Defect*: Used `get_optional_user` (bypassing `OPENTRACE_REQUIRE_AUTH=true`) and `current_user.get("user_id")` (always `None`, breaking per-user case isolation).
   - *Fix*: Replaced with `get_investigation_user` and `current_user.get("id")` across all 10 routes.
   - *Regression Test*: Verified `401` unauthenticated and `owner_id == "user-123"` when authenticated.

---

## 3. Known Remaining Security Hardening Notes
- **Plugin Loader (`src/opentrace/core/plugin_loader.py`)**: Dynamically imports `.py` files via `importlib.util` from local disk; should only be pointed at trusted administrator-controlled plugin directories.
- **DNS Rebinding**: `is_safe_target_host` validates resolved IPs prior to HTTP request and on redirects, though OS-level DNS TTL changes between `getaddrinfo` and socket connect remain an inherent limit of user-space HTTP hooks without custom socket pinning.
