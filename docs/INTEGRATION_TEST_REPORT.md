# Integration Test Report

**Branch:** `feature/verified-integrated-platform`  
**Test Suite:** `tests/integration/test_platform_verification.py` + full `tests/` suite  

---

## 1. End-to-End Workflows Verified

| Workflow | Test Case | Status | Details |
| :--- | :--- | :--- | :--- |
| **Username Investigation E2E** | `test_full_username_pipeline_e2e` | **PASSED** | Collection -> normalization -> provenance -> `UnifiedProfile` & `UnifiedIntelligenceProfile` -> correlation graph -> timeline -> `EvidenceVault` integrity -> JSON/CSV/HTML reports |
| **Email, Phone, Name, Domain** | `test_email_phone_name_and_domain_workflows` | **PASSED** | `EmailSyntaxModule`, `PhoneNumberingModule`, `NameIntelligenceModule`, `DomainIntelligenceModule` (mocked crt.sh/HTTP) |
| **GEOINT, CTI, Monitoring, Case, Offline AI** | `test_geoint_cti_monitoring_case_and_ai_offline` | **PASSED** | Satellite URLs, spatial contradictions, EXIF fallback, STIX 2.1 bundle, snapshot diff deduplication, SQLite `CaseManager`, Ollama offline heuristic fallback with `[Evidence #1]` |
| **Phase 4 Security Regressions** | `test_security_regressions_phase4` | **PASSED** | Rejects external `LocalAIAnalyst` host; enforces `401` on `/geoint`, `/monitoring`, `/cases` when auth enabled; blocks `169.254.169.254` webhook SSRF; verifies `owner_id == "user-123"` |

---

## 2. Full Suite Execution Summary
- **Command:** `python -m pytest tests -q`
- **Result:** **241 passed in 193.33s (0:03:13)** (0 failures, 0 skipped)
- **External Constraints:** Live third-party endpoints (GitHub, GitLab, crt.sh, Ollama) were exercised using controlled `respx` HTTP mocks and closed local sockets; no real individuals were queried.
