# OpenTrace OSINT — Master Improvement Roadmap (Phases 1–16)

> **Auditor & Lead Architect:** Principal Software Architect  
> **Date:** 2026-11-29  

---

## Milestone Execution Sequence

```mermaid
graph TD
    M0[Milestone 0: Audit & Baseline - COMPLETE] --> M1[Milestone 1: Critical Security Fixes]
    M1 --> M2[Milestone 2: Auth, API & Deployment Reliability]
    M2 --> M3[Milestone 3: Evidence Integrity & Artifact Vault]
    M3 --> M4[Milestone 4: Core Engine & Task Orchestration]
    M4 --> M5[Milestone 5: Source Health & Provider Protection]
    M5 --> M6[Milestone 6: OSINT Module Expansions]
    M6 --> M7[Milestone 7: Case Management Workspace]
    M7 --> M8[Milestone 8: Graph Intelligence & Visualizer]
    M8 --> M9[Milestone 9: CTI & GEOINT Capabilities]
    M9 --> M10[Milestone 10: Advanced SOCMINT Analysis]
    M10 --> M11[Milestone 11: Local AI Analyst via Ollama]
    M11 --> M12[Milestone 12: Scheduled Monitoring & Alerts]
    M12 --> M13[Milestone 13: Dynamic Plugin Architecture]
    M13 --> M14[Milestone 14: Frontend Experience & Analytics]
    M14 --> M15[Milestone 15: CLI, REST API & Desktop Packaging]
    M15 --> M16[Milestone 16: Final Performance & Hardening]
```

---

## Milestone Breakdown

### Milestone 0: Complete Codebase Audit & Baseline (Completed)
- **Status:** **COMPLETE & VERIFIED**
- **Deliverables:** Architecture audit, source inventory, feature matrix, security findings, bug tracker, database audit, deployment audit, test baseline.

### Milestone 1: Critical Security Remediations (Priority 1)
- **Goal:** Eliminate remote account takeover and critical security vulnerabilities.
- **Tasks:**
  1. Fix `SEC-01`: Remove reset token exposure in `/auth/forgot-password`; return generic constant responses.
  2. Fix `SEC-02`: Enforce validation failure at startup if `require_auth=True` or `ENVIRONMENT=production` and default JWT secret is unchanged.
  3. Fix `SEC-03`: Disambiguate API key middleware vs JWT Bearer authentication.
  4. Fix `SEC-04`: Enforce `validate_safe_url` on all outbound module requests and establish custom redirect transport hook against SSRF.
- **Verification Gate:** Automated unit and regression tests for password reset leakage, JWT forgery prevention, mixed authentication, and SSRF redirect rejection.

### Milestone 2: API, Deployment & Authentication Reliability
- **Goal:** Stabilize multi-tenant isolation, session handling, and frontend-to-backend production routing.
- **Tasks:**
  1. Fix `BUG-03`: Add Vercel rewrite proxy or frontend configuration fallback banner.
  2. Fix `SEC-07`: Implement token revocation on logout.
  3. Harden CORS handling for custom domains.

### Milestone 3: Evidence Integrity & Raw Artifact Vault
- **Goal:** Upgrade cryptographic evidence provenance to forensic standards.
- **Tasks:**
  1. Fix `SEC-05`: Transition `compute_evidence_hash` from 16-character truncation to full 64-character SHA-256 digests.
  2. Separate raw artifact byte hashing (`artifact_sha256`) from metadata summary hashing.
  3. Build verifiable evidence manifest export.

### Milestone 4: Core Engine & Task Orchestration
- **Goal:** Resolve task overwrites and improve investigation execution lifecycle.
- **Tasks:**
  1. Fix `BUG-01`: Introduce unique `task_id` per source execution to prevent metric overwrite on multi-target and recursive pivot searches.
  2. Implement structured execution telemetry (start time, end time, duration ms, retry count, failure reason).

### Milestone 5: Source Health, Rate Limiting & Normalization
- **Goal:** Improve provider protection and source availability reporting.
- **Tasks:**
  1. Implement token bucket rate limiter with Retry-After and exponential backoff.
  2. Distinguish operational statuses: `operational`, `degraded`, `rate_limited`, `unavailable`.
  3. Add circuit breaker for failing remote hosts.

### Milestone 6: OSINT Module Improvements
- **Goal:** Refine existing username, email, phone, and name adapters with higher fidelity parsing.

### Milestone 7: Investigation Case Management
- **Goal:** Build a multi-case workspace allowing analysts to group targets, attach notes, link evidence, and track case statuses.

### Milestone 8: Graph Intelligence
- **Goal:** Enhance relationship analysis with deterministic entity IDs (`BUG-04`), graph filtering, node grouping, and export formats (GEXF/GraphML).

### Milestone 9: CTI & GEOINT Modules
- **Goal:** Introduce MITRE ATT&CK / STIX 2.x IOC management and geospatial coordinate visualization.

### Milestone 10: SOCMINT Modules
- **Goal:** Public profile timeline extraction and interaction correlation.

### Milestone 11: AI Analyst (Local LLM via Ollama)
- **Goal:** Optional AI-assisted investigation summaries and IOC explanations grounded strictly in observed evidence.

### Milestone 12: Scheduled Monitoring & Automation
- **Goal:** Recurring scheduled investigations with diff detection and webhook/email notifications.

### Milestone 13: Dynamic Plugin Architecture
- **Goal:** Extensible plugin system with manifest declaration, capability sandboxing, and runtime enabling/disabling.

### Milestone 14: Frontend Experience & Analytics
- **Goal:** Add dedicated screens for CTI, GEOINT, Case Management, and Evidence Vault.

### Milestone 15: CLI, REST API & Desktop Packaging
- **Goal:** Expand CLI batch operations, OpenAPI specs, and evaluate Tauri desktop packaging.

### Milestone 16: Performance, Release Hardening & Final Audit
- **Goal:** Load testing, stress testing, documentation alignment, and production release tagging.
