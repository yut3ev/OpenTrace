# OpenTrace OSINT — Open-Source Project Integration Evaluation

> **Author:** Principal OSINT Platform Architect  
> **Status:** Evaluated and Adopted  
> **Date:** 2026-11-29  

---

## 1. Executive Summary & Evaluation Framework

To expand OpenTrace-OSINT's coverage without compromising architecture stability, legal compliance, or security, we conducted an in-depth evaluation of six prominent open-source OSINT projects.

### Evaluation Criteria:
1. **License Compatibility:** Avoid GPL contamination of OpenTrace's permissive MIT license.
2. **Dependency Footprint & Security:** Reject bloated, unmaintained, or vulnerable third-party dependencies.
3. **Execution Safety:** Ensure all outbound HTTP calls pass through OpenTrace's strict anti-SSRF and rate-limiting egress guards.
4. **Forensic Integrity:** Guarantee that raw cryptographic evidence (SHA-256 provenance) is preserved.

---

## 2. Project Evaluation Matrix

| Project | License | Activity / Health | Evaluation Outcome | Integration Strategy |
| :--- | :---: | :---: | :---: | :--- |
| **WhatsMyName** | CC0 1.0 (Public Domain) | **Very Active** | **ACCEPTED** | **Dataset Integration:** Native loader for WhatsMyName JSON site definitions. |
| **Sherlock** | MIT | **Active** | **ACCEPTED** | **Dataset & Pattern Integration:** Native parser for Sherlock-compatible schemas. |
| **Maigret** | MIT | **Active** | **ACCEPTED** | **Pattern & Heuristic Integration:** Extract SOCMINT profile parsing & soft-404 logic. |
| **theHarvester** | GPL-3.0 | **Active** | **ADAPTED / INSPIRED** | **Independent Implementation:** Native search abstractions to avoid GPL license infection. |
| **SpiderFoot** | MIT | **Legacy / Stalled** | **REJECTED (Direct)** | **Independent Modularization:** Re-implement DNS, RDAP, and CT modules cleanly. |
| **OpenOSINT** | Public Curated | **Active** | **ACCEPTED** | **Catalog Reference:** Standardize intelligence source taxonomies. |

---

## 3. Detailed Project Assessments

### 3.1 WhatsMyName (WebBreacher/WhatsMyName)
- **Repository:** https://github.com/WebBreacher/WhatsMyName
- **License:** CC0 1.0 Universal (Public Domain) — Completely compatible with MIT.
- **Analysis:** WhatsMyName maintains the industry gold standard curated JSON dataset (`wmn-data.json`) containing hundreds of site rules with `check_uri`, `account_existence_code`, `account_existence_string`, and categories.
- **Integration Approach:** **Dataset Integration**. OpenTrace introduces a native `WhatsMyNameSourceLoader` that ingests and validates WMN-format definitions, executing them through OpenTrace's `create_safe_client()` with full SSRF protection, rate limits, and cryptographic SHA-256 evidence hashing.

### 3.2 Sherlock (sherlock-project/sherlock)
- **Repository:** https://github.com/sherlock-project/sherlock
- **License:** MIT — Fully compatible.
- **Analysis:** Sherlock's JSON database defines detection heuristics (status codes, error strings, regex).
- **Integration Approach:** **Dataset Integration**. OpenTrace provides schema interoperability with Sherlock site configurations, allowing direct execution in OpenTrace's async orchestrator.

### 3.3 Maigret (soxoj/maigret)
- **Repository:** https://github.com/soxoj/maigret
- **License:** MIT — Fully compatible.
- **Analysis:** Maigret expands on Sherlock with recursive SOCMINT parsing (extracting bio, avatar, location, and tags). However, installing Maigret directly introduces heavy dependencies (Tor, Cloudscraper, PyPDF2) that introduce conflicts.
- **Integration Approach:** **Pattern & Heuristic Integration**. OpenTrace adapts Maigret's profile metadata extraction algorithms directly into native asynchronous Python adapters without external dependencies.

### 3.4 theHarvester (laramies/theHarvester)
- **Repository:** https://github.com/laramies/theHarvester
- **License:** GPL-3.0 — **License Hazard**.
- **Analysis:** Direct library importing of GPL-3.0 code into OpenTrace would legally force the entire OpenTrace codebase to become GPL-3.0 (viral licensing).
- **Integration Approach:** **Inspired Independent Clean-Room Implementation**. The search engine harvesting techniques (Google/Bing/DuckDuckGo dorking, passive DNS, certspotter APIs) are developed as clean-room MIT-licensed modules within OpenTrace, preserving legal integrity.

### 3.5 SpiderFoot (smicallef/spiderfoot)
- **Repository:** https://github.com/smicallef/spiderfoot
- **License:** MIT — Fully compatible.
- **Analysis:** SpiderFoot is a massive framework with unmaintained dependencies and high CVE vulnerability risks.
- **Integration Approach:** **Rejected Direct Integration / Native Modularization**. Rather than integrating SpiderFoot as a subprocess or dependency, OpenTrace implements targeted, lightweight modules for passive domain reconnaissance: RDAP, DNS records (MX, TXT, SPF, DMARC), and Certificate Transparency logs.

### 3.6 OpenOSINT (OpenOSINT/OpenOSINT)
- **Repository:** https://github.com/OpenOSINT/OpenOSINT
- **License:** Open Source Catalog.
- **Analysis:** Provides structured categorization across open intelligence categories.
- **Integration Approach:** **Taxonomy Alignment**. Standardized OpenTrace's source categorization against OpenOSINT taxonomy tiers.
