# OpenTrace OSINT — Actual Feature Matrix (Phase 0 Audit)

> **Auditor:** Principal Software Architect  
> **Date:** 2026-11-29  
> **Evaluation Standard:** Verification against real codebase implementation (not roadmap claims).  

---

## 1. Feature Status Legend
- **Operational & Verified:** Implemented, covered by passing tests, and confirmed working in execution.
- **Implemented (Refinement Needed):** Core logic implemented but contains known bugs, limitations, or missing edge-case handling.
- **Partially Implemented:** Scaffolding or basic logic exists, but full feature scope remains incomplete.
- **Planned:** Documented in roadmap but no functional code exists in the repository.

---

## 2. Core OSINT Capabilities Matrix

| Feature / Capability | Actual Status | Implemented Files | Notes & Deficiencies |
| :--- | :--- | :--- | :--- |
| **Username Intelligence** | **Operational & Verified** | `src/opentrace/modules/usernames/*` (118 adapters) | Broad coverage across social, dev, gaming, blogging. Status mapping verified. |
| **Email Intelligence** | **Operational & Verified** | `src/opentrace/modules/email/*` (13 adapters) | Syntax, disposable checks, DNS MX/SPF/DMARC, Gravatar, HIBP, CT, RDAP, PGP. |
| **Phone Intelligence** | **Operational & Verified** | `src/opentrace/modules/phone/*` (7 adapters) | Numbering plan, E.164 normalization, carrier prefix, HLR lookup, timezone rules. |
| **Name / Scholar Intelligence** | **Operational & Verified** | `src/opentrace/modules/people/*` (11 adapters) | Wikipedia, DBLP, OpenAlex, Crossref, ArXiv, Wikidata, Semantic Scholar. |
| **Web Search Intelligence** | **Operational & Verified** | `src/opentrace/modules/web/search.py` (2 adapters) | DuckDuckGo instant answer API and open web search query generation. |
| **Domain / Website Intelligence** | **Partially Implemented** | `email/free_osint.py` (RDAP, CT, DNS) | Available via email domain checks; dedicated standalone domain engine planned. |
| **SOCMINT (Social Intelligence)** | **Partially Implemented** | `usernames/social.py`, `extended_social.py` | Profile checks working; post analysis and interaction graphs planned. |
| **GEOINT (Geospatial Intel)** | **Planned** | None | Coordinate parsing, Map visualization planned for Phase 3. |
| **CTI (Threat Intelligence)** | **Planned** | None | STIX 2.x, TAXII, MISP, and IOC lifecycle planned for Phase 3. |
| **Cross-Source Correlation** | **Operational & Verified** | `src/opentrace/core/correlation.py` | Extracts entities and candidate edges. Conservative, avoids false merges. |
| **Recursive Pivoting Engine** | **Operational & Verified** | `src/opentrace/core/orchestrator.py:355-400` | Discovers emails/usernames in findings and triggers secondary search passes. |
| **Rate-Limited Scheduler** | **Operational & Verified** | `src/opentrace/core/scheduler.py` | Global & per-host bounded concurrency queues with retry tracking. |
| **SSRF Egress Guard** | **Implemented (Refinement Needed)** | `src/opentrace/core/ssrf.py` | Logic exists, but not plugged into `BaseUsernameAdapter` requests or redirects! |
| **Evidence Provenance & Hashing** | **Implemented (Refinement Needed)** | `src/opentrace/core/evidence.py` | Uses truncated 16-char hash and summary strings instead of raw artifact bytes. |
| **Report Exporters (JSON, CSV, HTML)** | **Operational & Verified** | `src/opentrace/reports/*` | CSV formula injection sanitization and HTML CSP hardening verified. |
| **Case Management** | **Partially Implemented** | `src/opentrace/storage/*` | Investigations table supports notes/status; dedicated multi-case workspace planned. |
| **AI Analyst (Local LLM)** | **Planned** | None | Ollama integration planned for Phase 7. |
| **Scheduled Monitoring** | **Planned** | None | Recurring jobs and change alerts planned for Phase 8. |
| **Dynamic Plugin Architecture** | **Partially Implemented** | `src/opentrace/modules/registry.py` | Centralized registry exists; dynamic runtime plugin loading planned for Phase 9. |

---

## 3. Frontend Screens Matrix

| Screen / UI View | Status | Component / File | Functional Connection |
| :--- | :--- | :--- | :--- |
| **Landing Page** | **Operational & Verified** | `frontend/src/pages/LandingPage.tsx` | Clean hero, animated graph hero, live platform metrics. |
| **Investigation Console** | **Operational & Verified** | `frontend/src/pages/Dashboard.tsx` | Target inputs, module selection, live progress, finding cards. |
| **Investigation Details** | **Operational & Verified** | `frontend/src/pages/InvestigationDetail.tsx` | Filterable findings, evidence drawer, retry button, exports. |
| **Source Catalog** | **Operational & Verified** | `frontend/src/components/SourcesCatalog.tsx` | Real-time source search, category badges, endpoint health. |
| **Platform Features** | **Operational & Verified** | `frontend/src/pages/FeaturesPage.tsx` | Technical architecture overview and security specs. |
| **Privacy & Security** | **Operational & Verified** | `frontend/src/pages/PrivacyTermsPage.tsx` | Legal boundaries, rate-limit policies, data retention. |
| **Authentication Modal** | **Operational & Verified** | `frontend/src/components/AuthModal.tsx` | Login, Registration, JWT token management. |
| **Dedicated Domain / CTI / GEOINT Views** | **Planned** | None | Planned for Phase 10 frontend expansion. |
| **Case Management Workspace** | **Planned** | None | Planned for Phase 5 & Phase 10. |
| **AI Analyst Assistant Pane** | **Planned** | None | Planned for Phase 7 & Phase 10. |
