# OpenTrace OSINT — Search Provider Matrix & Integration Guide

> **Author:** Principal OSINT Platform Architect  
> **Date:** 2026-11-29  

---

## 1. Search Provider Architecture Overview

OpenTrace abstracts web discovery through a pluggable `BaseSearchProvider` interface. The engine fans out queries concurrently to active providers without relying on a single vendor or requiring paid subscriptions.

```mermaid
graph TD
    Query[Investigation Target / Name Variant] --> SPM[SearchProviderManager]
    SPM --> DDG[DuckDuckGo Instant Answer API - $0 Free]
    SPM --> Wiki[Wikipedia MediaWiki API - $0 Free]
    SPM --> Crossref[Crossref DOI & Academic Index - $0 Free]
    SPM --> Google[Google Custom Search JSON API - Opt Key]
    DDG --> Agg[Result Normalizer & Deduplicator]
    Wiki --> Agg
    Crossref --> Agg
    Google --> Agg
    Agg --> Provenance[Cryptographic Evidence Vault & Provenance]
```

---

## 2. Search Provider Matrix

| Provider ID | Provider Name | Access Type | Cost | Environment Variables | Rate Limit | Timeout |
| :--- | :--- | :---: | :---: | :--- | :---: | :---: |
| `search.duckduckgo_instant` | DuckDuckGo Instant Answer | Public Web API | **$0 Free** | None | 2 rps | 6.0s |
| `search.wikipedia_public` | Wikipedia MediaWiki Search | Public Web API | **$0 Free** | None | 5 rps | 6.0s |
| `search.crossref_public` | Crossref Scholarly Index | Public Open API | **$0 Free** | None | 5 rps | 8.0s |
| `search.google_custom` | Google Custom Search API | Commercial Key | Optional Key | `GOOGLE_SEARCH_API_KEY`, `GOOGLE_SEARCH_CX` | 1 rps | 6.0s |
| `search.bing_search` | Microsoft Bing Search API | Commercial Key | Optional Key | `BING_SEARCH_API_KEY` | 1 rps | 6.0s |

---

## 3. Rate Limiting, SSRF Protection & Error Handling

- **Egress Guard:** All search provider requests invoke `validate_safe_url(url)` and use `create_safe_client()` to block internal network access and open redirect bounces.
- **Fail-Safe Fallback:** If a commercial API key is absent or a provider fails with an HTTP 429/500, the manager logs the event and continues aggregating findings from operational free-tier providers without throwing an unhandled exception.
- **Deduplication:** Results are normalized and deduplicated across providers based on canonical URL formatting (`url.lower().rstrip('/')`).
