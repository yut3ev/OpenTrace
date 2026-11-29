# Feature Operational Matrix

**Branch:** `feature/verified-integrated-platform`

Honest classification of every platform subsystem based on direct inspection and executed tests:

| Subsystem | Classification | Verification Basis | Notes / External Requirements |
| :--- | :--- | :--- | :--- |
| **Security Controls (SEC-01..04)** | **Operational** | Unit & regression tests passing | Includes Phase 4 fixes on `ai_analyst`, `geoint`, `monitoring`, `cti`, `cases` |
| **Unified Profile Schema (`unified_profile.py` & `profile.py`)** | **Operational** | Unit & E2E integration tests passing | Both Milestone 2 (`UnifiedProfile`) and Deep Enrichment (`UnifiedIntelligenceProfile`) integrated |
| **Adapter Output Contract & Normalizer** | **Operational** | Unit & E2E integration tests passing | Backward-compatible across 149+ adapters |
| **Username, Email, Phone, Name, Domain Adapters** | **Operational** | Unit & mocked integration tests passing | Live external calls depend on upstream public availability and rate limits |
| **Entity Resolution & Correlation Graph** | **Operational** | Unit & E2E tests passing | JSON & GraphML exports, relationship timeline, conservative candidate linking |
| **GEOINT & EXIF Engine** | **Operational** | Unit & API tests passing | Offline gazetteer + Pillow EXIF extraction + Copernicus/NASA deep links |
| **CTI & STIX 2.1 Engine** | **Operational** | Unit & E2E tests passing | MITRE ATT&CK TA0043 mapping, STIX 2.1 bundle export, passive feed matching |
| **Evidence Vault** | **Operational** | Unit & E2E tests passing | SHA-256 artifact integrity verification & custody chain |
| **Case Management** | **Operational** | Unit & API tests passing | SQLite-backed multi-target cases with tenant isolation |
| **Scheduled Monitoring & Budgets** | **Partially Operational** | Unit & API tests passing | Snapshot diff & budgets verified; background cron scheduler daemon requires external worker loop |
| **Local AI Analyst (Ollama)** | **Requires External Config** | Heuristic fallback operational & tested | Live LLM synthesis requires running Ollama daemon (`127.0.0.1:11434`) |
| **Dynamic Plugin Loader** | **Operational** | Unit tests passing | Local disk plugin discovery (`OSINTModule` subclasses) |
| **SQLite Storage & Migrations (v1, v2)** | **Operational** | Migration & CRUD tests passing | Non-destructive v2 migration verified |
| **PostgreSQL Storage & Migrations (v1, v2)** | **Requires External Config** | SQL schema & mypy strict verified | Requires live PostgreSQL instance (`DATABASE_URL`) for runtime execution |
| **React + TypeScript Frontend** | **Operational** | `tsc -b && vite build` clean (2.50s) | All components and types synchronized |
| **Tauri Desktop (`src-tauri/`)** | **Requires External Config** | Config & Rust manifest inspected | Host lacks `cargo`/`rustc`; requires Rust toolchain to compile binary |
