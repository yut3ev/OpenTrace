# Search Capabilities & Profiles

## 1. Search Profiles (`InvestigationRequest.profile`)
- **`quick`**: Prioritizes fast, free, and configured adapters (`timeout <= 5.0s` and `is_configured() == True`).
- **`standard`** *(default)*: Balanced coverage across all configured public adapters; automatically skips unconfigured `requires_api_key` adapters with explicit warning explanations.
- **`deep`**: Exhaustive execution across all configured sources, including slower archive/corporate endpoints and recursive pivoting when enabled.
- **`selected`**: Executes only the explicit `modules` list chosen by the analyst.

## 2. Dynamic Coverage Telemetry
- `/api/v1/stats` returns real-time `total_active_modules`, `adapters_by_target`, `adapters_by_status`, and `requires_api_key_count` directly from `ModuleRegistry`.
- `/api/v1/modules` exposes `effective_status()`, `requires_api_key`, and `is_configured` so the UI never displays unconfigured adapters as operational.
- Partial results, cancellation, and skipped-source reasons are preserved in `InvestigationResponse.warnings` and `summary.metrics`.
