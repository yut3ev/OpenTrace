# Unified Profile Schema Specification

## 1. Overview
The OpenTrace Unified Profile Schema (`src/opentrace/core/unified_profile.py`) provides a standardized, extensible intelligence representation across heterogeneous OSINT adapters.

All profile attributes are optional (`None` by default) when an upstream source does not expose them; unavailable information is never fabricated.

---

## 2. Supported Entity Types (`EntityType`)
- `person`: Human subject
- `username`: Handle or alias across platforms
- `email`: Email address
- `phone`: Telephone identifier
- `domain`: DNS domain
- `organization`: Legal or informal organization
- `website`: Web domain or URL property
- `social_account`: Platform-specific social account

---

## 3. Core Models

### 3.1 `UnifiedProfile`
| Field | Type | Description |
| :--- | :--- | :--- |
| `profile_id` | `str` | Stable internal identifier |
| `entity_type` | `EntityType` | Entity classification |
| `platform` | `str \| None` | Canonical platform name |
| `platform_account_id` | `str \| None` | Upstream numeric or string account ID |
| `username` | `str \| None` | Observed handle |
| `display_name` | `str \| None` | Public display name |
| `profile_url` | `str \| None` | Direct public profile URL |
| `avatar_url` | `str \| None` | Public avatar/media URL |
| `biography` | `str \| None` | Public bio or description |
| `location` | `str \| None` | Publicly declared location |
| `website` | `str \| None` | Publicly declared website |
| `social_links` | `list[str]` | Extracted outbound social links |
| `professional_info` | `dict[str, Any]` | Company, title, or org metadata |
| `statistics` | `dict[str, Any]` | Followers, repos, stars, etc. |
| `metadata` | `dict[str, Any]` | General structured metadata |
| `activity_refs` | `list[str]` | References to public activity events |
| `first_observed_at` | `datetime \| None` | UTC timestamp of earliest observation |
| `last_observed_at` | `datetime \| None` | UTC timestamp of latest observation |
| `platform_created_at` | `datetime \| None` | Account creation timestamp (only if explicitly exposed) |
| `collected_at` | `datetime \| None` | UTC collection timestamp |
| `source_refs` | `list[str]` | List of contributing source IDs |
| `observations` | `list[AttributeObservation]` | Attribute-level observations |
| `sources` | `list[IntelligenceSource]` | Contributing source registry metadata |
| `capabilities_declared` | `list[AdapterCapability]` | Explicit adapter capabilities |
| `platform_data` | `dict[str, Any]` | Extension namespace for platform-specific fields |
