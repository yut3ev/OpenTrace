# Adapter Output Contract & Compatibility

## 1. Purpose
`AdapterOutputContract` (`src/opentrace/core/adapter_contract.py`) provides a backward-compatible normalization layer enabling all 149+ existing OSINT modules to produce `UnifiedProfile` records without requiring an immediate rewrite of every adapter.

---

## 2. Legacy vs Enriched Output Handling
1. **Legacy Existence-Only Findings**:
   - Findings with `status in ("found", "info")` are converted to minimal `UnifiedProfile` objects with `AdapterCapability.account_discovery`.
   - Findings with `status in ("not_found", "unknown", "error")` return `None`.
2. **Enriched Findings**:
   - When `data` includes structured attributes (`display_name`, `bio`, `location`, `avatar_url`, `created_at`, `followers`), corresponding `AttributeObservation` entries are synthesized and capabilities (`profile_extraction`, `profile_media`, `account_creation_date`) are declared accurately.

---

## 3. Explicit Capability Declarations (`AdapterCapability`)
- `account_discovery`
- `profile_extraction`
- `public_metadata`
- `public_activity`
- `profile_media`
- `account_creation_date`

Capabilities are tracked independently of operational health status. A discovery-only adapter is never falsely marked as profile-extraction-capable.
