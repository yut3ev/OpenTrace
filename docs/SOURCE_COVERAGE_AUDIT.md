# Source Coverage Audit & Gap Analysis (Phase 0)

**Branch:** `feature/source-expansion-coverage-upgrade`  
**Audit Date:** 2026-11-30  

---

## 1. Automated Inventory Summary

| Source Layer | Raw Count | Unique IDs | Notes |
| :--- | :---: | :---: | :--- |
| **`ModuleRegistry` (`get_default_registry()`)** | 155 | 155 | Active runtime adapters across `username`, `email`, `phone`, `name`, `web` |
| **`sources/manifest.yaml`** | 154 | 154 | 149 marked `implemented`, 5 marked `planned` (`discord`, `instagram`, `linkedin`, `tiktok`, `x_twitter`) |
| **In Registry, Missing from Manifest** | 6 | 6 | `people.name_intelligence`, `web.domain_intelligence`, `username.wmn_archiveorg`, `username.wmn_bandcamp`, `username.wmn_keybasepublic`, `username.wmn_letterboxd` |
| **In Manifest, Missing from Registry** | 5 | 5 | Planned platforms requiring private auth or restricted APIs |

---

## 2. Coverage by Domain (Pre-Upgrade)

| Target Type | Registered Adapters | Key Gaps Identified |
| :--- | :---: | :--- |
| **`username`** | 122 | 4 WhatsMyName functional overlaps (`wmn_archiveorg`, `wmn_bandcamp`, `wmn_keybasepublic`, `wmn_letterboxd`) with existing adapters (`archive_org`, `bandcamp`, `keybase`, `letterboxd`) |
| **`email`** | 13 | `email.hibp` and `email.hunter_verifier` misreported as `implemented` instead of `requires_api_key` when keys are unset; missing explicit DKIM selector checks alongside SPF/DMARC |
| **`phone`** | 7 | `phone.provider_api` and `phone.hlr_lookup` misreported as `implemented` instead of `requires_api_key` when keys are unset |
| **`name`** | 12 | Strong academic coverage (OpenAlex, Crossref, DBLP, arXiv, Semantic Scholar) and Wikipedia/Wikidata; missing **ORCID Public API** and **GDELT** news/entity search |
| **`web` / Domain** | 3 | Missing **Wayback Machine CDX**, **Common Crawl Index**, and **SEC EDGAR** corporate filings search |

---

## 3. Architectural & UX Gaps Identified
1. **Hardcoded Counts in Frontend:** `118` and `149` were hardcoded across `InvestigationForm.tsx`, `Layout.tsx`, `Dashboard.tsx`, `LandingPage.tsx`, `IntelGraphHero.tsx`, `FeaturesPage.tsx`, and `App.tsx` instead of deriving dynamically from `/api/v1/stats` and `/api/v1/sources`.
2. **Honest Status Taxonomy:** Adapters requiring unconfigured API keys (`email.hibp`, `email.hunter_verifier`, `phone.provider_api`, `phone.hlr_lookup`) reported `status="implemented"` and `requires_api_key=False`.
3. **Search Profiles:** `InvestigationRequest` lacked an explicit `search_profile` (`quick`, `standard`, `deep`, `selected`) to balance speed vs exhaustive coverage.
