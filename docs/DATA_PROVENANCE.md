# Data Provenance & Attribute Lifecycle

## 1. Attribute-Level Provenance
Every extracted field is recorded as an `AttributeObservation` preserving full source attribution, collection method, verification state, visibility classification, and cryptographic evidence hash.

### Fields
- `observation_id`: Unique 8-char identifier
- `field_name`: Normalized snake_case attribute name
- `value`: Observed string value
- `source_id` / `source_platform` / `source_url`: Source attribution
- `collected_at` / `source_updated_at`: UTC timestamps
- `extraction_method`: `api_public`, `html_metadata`, `declared`, `inferred`, `dns_lookup`, `whois`, `manual`
- `confidence`: `none`, `low`, `medium`, `high`
- `verification_status`: `verified`, `observed`, `inferred`, `conflicting`, `unavailable`, `not_exposed`, `restricted`, `failed`
- `visibility`: `public`, `authorized`, `internal`, `unknown`
- `evidence_id` / `evidence_hash`: Integrity custody references

---

## 2. Conflict Preservation & Deterministic Selection
OpenTrace **never silently overwrites** conflicting observations.
- Multiple observations for the same `field_name` from distinct sources are stored side-by-side.
- `UnifiedProfile.has_conflicts(field_name)` detects case-insensitive value discrepancies.
- `UnifiedProfile.get_latest_observation(field_name)` deterministically selects the winning value sorted by `(confidence_rank, collected_at)` descending.

---

## 3. Confidence & Verification Methodology
- **`verified`**: Confirmed via cryptographic signature, verified badge, or authoritative API response.
- **`observed`**: Directly observed on a public page or API response.
- **`inferred`**: Derived heuristically; never presented as verified fact.
- **`conflicting`**: Multiple sources report incompatible values.
- **`not_exposed` / `unavailable` / `restricted` / `failed`**: Honest accounting when data cannot be retrieved.
