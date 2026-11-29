# Milestone 2 — Implementation Report: Unified Profile Schema & Data Architecture

**Branch:** `milestone-2-unified-profile-schema` (branched from `milestone-1-security-remediations` @ `6aeeea8`)  
**Commits:**
- `4d207a4` — `feat(schema): add unified profile model, provenance, normalizer, and adapter contract`
- `07826ab` — `feat(storage,api,reports): integrate unified profile persistence, REST routes, reports, and tests`

---

## 1. Changed & Added Files

### Core Architecture & Models
- `src/opentrace/core/unified_profile.py` (NEW): `UnifiedProfile`, `AttributeObservation`, `IntelligenceSource`, `ProfileRelationship`, `EntityType`, `VerificationState`, `VisibilityClass`, `ExtractionMethod`, `AdapterCapability`.
- `src/opentrace/core/adapter_contract.py` (NEW): `AdapterOutputContract` converting legacy existence-only findings and enriched findings into `UnifiedProfile` instances, plus conflict-preserving `merge_profiles`.
- `src/opentrace/core/profile_normalizer.py` (NEW): `ProfileNormalizer` for platform names, UTC timestamps, URLs, snake_case field names, numerics, image URLs, and duplicate observation detection.
- `src/opentrace/core/correlation.py` (MODIFIED): Added `build_profile_relationships` supporting `SAME_USERNAME`, `CONFLICTS_WITH`, `OWNS_PUBLIC_WEBSITE` without auto-merging identities.
- `src/opentrace/core/orchestrator.py` (MODIFIED): Synthesizes `profiles` and `profile_relationships` on completed investigations and persists them to `StorageBackend`.

### Database & Storage
- `src/opentrace/storage/migrations/runner.py` (MODIFIED): Added non-destructive SQLite Schema Migration `v2` (`profiles`, `profile_observations`, `intelligence_sources`, `profile_relationships`).
- `src/opentrace/storage/interface.py` (MODIFIED): Added abstract profile, observation, and relationship persistence methods to `StorageBackend`.
- `src/opentrace/storage/memory.py` (MODIFIED): Implemented profile persistence methods in `MemoryStorage`.
- `src/opentrace/storage/sqlite.py` (MODIFIED): Implemented profile persistence methods in `SQLiteStorage`.
- `src/opentrace/storage/postgres.py` (MODIFIED): Added PostgreSQL Schema Migration `v2` and profile persistence methods in `PostgreSQLStorage`.

### API, Reports, & Frontend
- `src/opentrace/api/schemas/investigation.py` (MODIFIED): Added `profiles` and `profile_relationships` fields to `InvestigationResponse`.
- `src/opentrace/api/routes/profiles.py` (NEW): Added `/api/v1/profiles` REST endpoints with pagination, filtering, and auth (`get_investigation_user`).
- `src/opentrace/api/app.py` (MODIFIED): Mounted `profiles_router` under `/api/v1`.
- `src/opentrace/reports/csv_report.py` (MODIFIED): Added `verification_status` and `profile_id` columns.
- `src/opentrace/reports/html_report.py` (MODIFIED): Added `Unified Profiles` table section.
- `frontend/src/types.ts` (MODIFIED): Synchronized TypeScript interfaces (`UnifiedProfile`, `AttributeObservation`, `IntelligenceSourceEntry`, `ProfileRelationship`, enums).

### Tests & Documentation
- `tests/unit/test_unified_profile.py` (NEW): 25 unit & integration tests covering schema, provenance, conflicts, normalizer, migrations, storage, reports, API, and Milestone 1 security preservation.
- `docs/UNIFIED_PROFILE_SCHEMA.md` (NEW)
- `docs/DATA_PROVENANCE.md` (NEW)
- `docs/ADAPTER_OUTPUT_CONTRACT.md` (NEW)
- `docs/DATABASE_MIGRATION_NOTES.md` (NEW)

---

## 2. Verification Commands & Observed Results

| Check | Command | Result |
| :--- | :--- | :--- |
| **Full Pytest Suite** | `python -m pytest tests -q` | **183 passed** in 175.58s (0 failed, 0 skipped) |
| **Mypy Strict** | `python -m mypy --config-file pyproject.toml src/opentrace` | **Success: no issues found in 87 source files** |
| **Ruff Linter** | `python -m ruff check src` | **All checks passed!** |
| **Frontend Build** | `cd frontend && npm run build` | **Built in 2.61s** (`tsc -b && vite build` clean) |

---

## 3. Limitations & Scope Notes
- Existing 149+ adapters were **not** rewritten in Milestone 2; they continue working seamlessly via `AdapterOutputContract.from_legacy_finding()`. Platform-specific deep extraction adapters belong to Milestone 3+.
- Live PostgreSQL integration was verified at the SQL schema / type-checking level; runtime tests targeted `SQLiteStorage` and `MemoryStorage`.
- Milestone 1 security controls (`SEC-01` through `SEC-04`) remain intact and verified by regression tests.
