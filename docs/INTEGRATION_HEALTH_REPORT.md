# OpenTrace-OSINT — Integration Health Report

## 1. Source Inventory Overview

The OpenTrace investigation engine integrates two complementary source tiers:
1. **Automated OSINT Adapters:** 149+ registered modules executing live queries across 7 target modalities.
2. **Curated 100-Source Package:** Direct search catalogue with query synthesis templates across 4 priority tiers.

---

## 2. Priority Classification & Status

### Tier P0: Core Automated Baseline (14 Sources)
These modules are mission-critical, free of cost, require no API key, and are fully automated:
- **Maigret Core Username Engine:** High-reliability social footprint mapping.
- **WhatsMyName Public Dataset:** Curated social, developer, and gaming account presence checks.
- **XposedOrNot Public API:** Zero-cost breach metadata query without credential handling.
- **RDAP Domain Lookups:** ICANN/ARIN/RIPE registered domain entity lookups.
- **crt.sh Certificate Transparency:** Subdomain and historical SSL certificate discovery.
- **Wayback Machine CDX API:** Historical snapshot and past domain URL discovery.
- **Common Crawl Index:** Public web crawl metadata lookup.
- **OpenAlex API:** Academic literature, author affiliations, and research outputs.
- **Wikidata SPARQL:** Semantic knowledge graph entity resolution.
- **libphonenumber:** Local offline ITU-T E.164 phone validation, carrier, and geocoding.
- **ExifTool:** Local forensic image metadata extraction.

### Tier P1: Secondary Automated & Key-Required Integrations (62 Sources)
- **GitHub Intelligence (REST API & GitLeak):** Public commit email discovery, author names, heatmaps, and cryptographic keys.
- **Telegram Public OSINT:** Public channels, messages, and forwarded message chain analytics.
- **GreyNoise Community API:** Public scanner / bot / noise IP intelligence.
- **Shodan / VirusTotal / URLScan:** Optional enrichments requiring user-supplied API keys (gracefully skipped if key omitted).

### Tier P2: Manual Direct Search Queries (23 Sources)
Manual direct links providing query templates for specialized search engines, archive viewers, and corporate registers:
- Google, Bing, Brave, DuckDuckGo, Yandex Dork queries.
- Specialized viewers: DNSDumpster, Robtex, ViewDNS, BuiltWith, DorkSearch, OSINT.CABAL.

### Rejected Sources (1 Source)
- **Holehe (Row 31 in CSV):** Explicitly rejected and disabled in accordance with the OpenTrace ethical security policy. Account recovery enumeration triggers notification emails/SMS to targets, creating operational exposure and alert fatigue.

---

## 3. Operational Resilience & Fault Tolerance

- **Silent Failure Prevention:** If an external service returns HTTP 429 (Rate Limited) or HTTP 500, the module returns an explicit `FindingStatus.error` or `FindingStatus.rate_limited` finding with status code and error message.
- **Partial Failure Isolation:** An error in one provider (e.g. timeout on an external API) is isolated using `asyncio.gather(return_exceptions=True)`. It does not abort the investigation or corrupt findings from other healthy providers.
- **Missing API Key Behavior:** Key-required modules check `os.environ.get(...)`. If the key is absent, the provider transitions to `ProviderAvailability.requires_key` and is cleanly skipped without raising unhandled exceptions.
