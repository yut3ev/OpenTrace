# Source Integration Matrix

**Branch:** `feature/source-expansion-coverage-upgrade`  
**Total Registered Adapters:** 160 (156 free/public + 4 `requires_api_key` + 5 planned in manifest)

---

## 1. Coverage by Investigation Domain

| Domain | Adapters | Access Types | Key Extracted Fields |
| :--- | :---: | :--- | :--- |
| **Username** | 122 | `public_api`, `public_web` | `username`, `display_name`, `profile_url`, `avatar_url`, `bio`, `location`, `followers`, `created_at` |
| **Email** | 13 | `local_analysis`, `public_api`, `requires_api_key` | `syntax`, `mx_records`, `spf`, `dmarc`, `dkim_selectors`, `disposable`, `gravatar`, `rdap`, `ct` |
| **Phone** | 7 | `local_analysis`, `requires_api_key` | `e164`, `country_code`, `line_type`, `prefix_metadata`, `timezone_estimate` (no owner identity) |
| **Name / Person** | 14 | `public_api` | `orcid_id`, `wikidata_id`, `wikipedia_extracts`, `openalex/crossref/dblp/arxiv/semantic_scholar`, `gdelt_articles` |
| **Web / Domain / Corporate** | 7 | `public_api`, `public_web` | `dns_records`, `crt_sh`, `security_txt`, `wayback_snapshots`, `common_crawl_records`, `sec_edgar_filings` |

---

## 2. Newly Integrated High-Value Sources (Phase 2)

| Module ID | Source | License / Terms | Auth Required | Entity Kind |
| :--- | :--- | :--- | :---: | :--- |
| `people.orcid` | ORCID Public API v3.0 | CC0 | No | `academic_author` |
| `people.gdelt` | GDELT Doc 2.0 API | Open Data | No | `person_candidate` / `domain` |
| `web.wayback_cdx` | Internet Archive Wayback CDX | Public Archive | No | `domain` |
| `web.common_crawl` | Common Crawl Index API | Common Crawl Terms | No | `domain` |
| `web.sec_edgar` | SEC EDGAR Search Index | US Public Domain | No | `organization` |
