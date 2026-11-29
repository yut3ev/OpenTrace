# Profile Data Model Specification

## 1. Overview

The OpenTrace Profile Data Model provides a unified, strongly-typed schema for representing subjects, accounts, identifiers, activity events, and visual media across heterogeneous intelligence sources.

All models are defined using **Pydantic V2** under `src/opentrace/api/schemas/profile.py`.

---

## 2. Core Schema Hierarchy

```
UnifiedIntelligenceProfile
|-- target_query: str
|-- primary_display_name: str | None
|-- accounts: list[ConnectedAccount]
|-- display_names: list[ProfileAttribute]
|-- biographies: list[ProfileAttribute]
|-- locations: list[ProfileAttribute]
|-- websites: list[ProfileAttribute]
|-- organizations: list[ProfileAttribute]
|-- emails: list[ProfileAttribute]
|-- phone_numbers: list[ProfileAttribute]
|-- stats: ProfileStatistics
|-- timeline: list[PublicActivityEvent]
|-- media: list[ProfileMediaItem]
|-- contradictions: list[ProfileContradiction]
+-- confidence_score: float (0.0 - 1.0)
```

---

## 3. Schema Definitions

### 3.1 `ProfileAttribute`
Represents an individual extracted attribute with full provenance.

```python
class ProfileAttribute(BaseModel):
    value: str
    source: str
    confidence: Literal["low", "medium", "high"]
    extraction_method: Literal["api_public", "html_metadata", "declared", "inferred"]
    evidence_hash: str
    retrieved_at: datetime
```

### 3.2 `ConnectedAccount`
Represents a confirmed or probable social account identity on an external platform.

| Field | Type | Description |
| :--- | :--- | :--- |
| `platform` | `str` | Name of the platform (e.g., `"GitHub"`, `"GitLab"`, `"Twitter"`) |
| `account_id` | `str | None` | Platform internal identifier |
| `username` | `str` | Handle or username on platform |
| `profile_url` | `str` | Direct hyperlink to the public profile |
| `is_verified` | `bool` | Whether the account carries an official platform verification badge |
| `status` | `Literal["active", "inactive", "suspended", "unknown"]` | Current status |
| `evidence_hash` | `str` | Deterministic SHA-256 custody reference |

### 3.3 `PublicActivityEvent`
Represents a timestamped action or milestone publicly visible on an external source.

| Field | Type | Description |
| :--- | :--- | :--- |
| `event_id` | `str` | Unique 8-char event identifier |
| `platform` | `str` | Source platform |
| `event_type` | `str` | `account_created`, `last_active`, `commit_pushed`, `profile_updated` |
| `timestamp` | `datetime` | UTC timestamp of the event |
| `description` | `str` | Human-readable explanation of event |
| `source_url` | `str | None` | Direct link to public post/event |
| `evidence_hash` | `str` | Forensic hash of event payload |

### 3.4 `ProfileMediaItem`
Catalog of visual media discovered across target profiles.

| Field | Type | Description |
| :--- | :--- | :--- |
| `media_id` | `str` | Unique asset hash |
| `url` | `str` | Public direct image URL |
| `media_type` | `Literal["avatar", "banner", "post_image", "badge"]` | Asset classification |
| `platform` | `str` | Platform where image was found |
| `sha256` | `str | None` | Cryptographic image digest if downloaded |
| `description` | `str | None` | Context or alt-text |

### 3.5 `ProfileContradiction`
Surfaces analytical and factual contradictions identified during multi-source correlation.

| Field | Type | Description |
| :--- | :--- | :--- |
| `attribute_type` | `str` | `location`, `birth_date`, `employment` |
| `source_a` | `str` | First contradictory source |
| `value_a` | `str` | Value declared by Source A |
| `source_b` | `str` | Second contradictory source |
| `value_b` | `str` | Value declared by Source B |
| `severity` | `Literal["low", "medium", "high"]` | Contradiction impact |
