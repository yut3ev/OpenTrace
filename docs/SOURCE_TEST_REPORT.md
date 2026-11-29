# Source Expansion Test & Verification Report

**Branch:** `feature/source-expansion-coverage-upgrade`  
**Date:** 2026-11-30  

---

## 1. Exact Counts Summary
- **Total Registered Adapters (`ModuleRegistry`):** **160** (155 prior + 5 new: `people.orcid`, `people.gdelt`, `web.wayback_cdx`, `web.common_crawl`, `web.sec_edgar`)
- **Free / No-Key Adapters:** **156**
- **Optional `requires_api_key` Adapters:** **4** (`email.hibp`, `email.hunter_verifier`, `phone.provider_api`, `phone.hlr_lookup`)
- **Planned (Manifest Only):** **5** (`discord`, `instagram`, `linkedin`, `tiktok`, `x_twitter`)
- **Functional Overlaps Documented (Not Deleted):** **4** (`wmn_archiveorg`, `wmn_bandcamp`, `wmn_keybasepublic`, `wmn_letterboxd`)

---

## 2. Verification Commands & Observed Outputs

| Check | Command | Observed Result |
| :--- | :--- | :--- |
| **Full Pytest Suite** | `python -m pytest tests -q` | **247 passed in 208.56s (0:03:28)** (0 failed, 0 skipped) |
| **New Source Expansion Tests** | `python -m pytest tests/unit/test_source_expansion_adapters.py -v` | **6 passed in 2.97s** |
| **Ruff Format Check** | `python -m ruff format --check .` | **226 files already formatted** |
| **Ruff Lint Check** | `python -m ruff check .` | **All checks passed!** |
| **Mypy Strict Check** | `python -m mypy --config-file pyproject.toml src/opentrace` | **Success: no issues found in 111 source files** |
| **Frontend Build** | `cd frontend && npm run build` | **✓ built in 2.38s** (`tsc -b && vite build`) |

---

## 3. Changed & Added Files
- `src/opentrace/modules/base.py` (MODIFIED): Added `privacy_classification`, `is_passive`, `aliases`, `last_verified_at`, `is_configured()`, `effective_status()`.
- `src/opentrace/modules/email/hibp.py`, `extended_email.py`, `phone/extended_phone.py`, `phone/provider.py` (MODIFIED): Set honest `requires_api_key=True` and `implementation_status="requires_api_key"`.
- `src/opentrace/modules/email/security.py` (MODIFIED): Added passive DKIM selector TXT lookup (`default`, `google`, `selector1`).
- `src/opentrace/modules/people/orcid_gdelt.py` (NEW): `OrcidPublicModule` & `GdeltNewsModule`.
- `src/opentrace/modules/web/archives_and_corporate.py` (NEW): `WaybackCdxModule`, `CommonCrawlIndexModule`, `SecEdgarCompanyModule`.
- `src/opentrace/modules/registry.py` (MODIFIED): Registered all 5 new modules.
- `src/opentrace/api/routes/modules.py` & `stats.py` (MODIFIED): Dynamic adapter counts and honest status reporting.
- `src/opentrace/core/orchestrator.py` (MODIFIED): Profile-based filtering (`quick`, `standard`, `deep`) skipping unconfigured `requires_api_key` modules with explicit warnings.
- `frontend/src/types.ts`, `InvestigationForm.tsx`, `Layout.tsx`, `Dashboard.tsx` (MODIFIED): Dynamic target counts and Search Profile selector (`quick`, `standard`, `deep`).
- `tests/unit/test_source_expansion_adapters.py` (NEW): 6 unit/integration tests with `respx` mocks.
- `docs/SOURCE_COVERAGE_AUDIT.md`, `SOURCE_INTEGRATION_MATRIX.md`, `SEARCH_CAPABILITIES.md`, `PROVIDER_SETUP.md`, `PRIVACY_AND_COLLECTION_POLICY.md`, `SOURCE_TEST_REPORT.md` (NEW).

---

## 4. Known Limitations
- All HTTP integration tests for external APIs (`ORCID`, `GDELT`, `Wayback`, `Common Crawl`, `SEC EDGAR`) use controlled `respx` mocks so CI never depends on external uptime or rate limits.
- Live runtime behavior of external public endpoints remains subject to upstream rate limits and availability.
