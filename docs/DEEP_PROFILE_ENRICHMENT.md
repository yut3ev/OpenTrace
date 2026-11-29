# Deep Profile Enrichment Engine & Architecture

## 1. Executive Summary & Philosophy

The **OpenTrace Deep Profile Enrichment Engine** transforms OpenTrace-OSINT from a binary account-existence scanner (`FOUND` / `NOT_FOUND`) into a comprehensive, evidence-driven public profile intelligence platform. 

In traditional OSINT checkers, investigations simply verify whether a target username exists on a list of websites. OpenTrace goes significantly deeper: for every supported and legally accessible public source, OpenTrace collects, normalizes, cryptographically signs, and cross-references all publicly declared attributes, metadata, activity timelines, and visual assets without requiring paid API keys or violating source terms.

---

## 2. Core Architecture

The Deep Profile Enrichment architecture is structured into four decoupled layers:

```
+-----------------------------------------------------------------------------------+
|                              Presentation Layer                                   |
|   (UnifiedProfileCard, AccountMatrix, ProfileTimeline, ProfileMediaGallery)       |
+-----------------------------------------------------------------------------------+
                                         ^
                                         | REST API / JSON Serialization
+-----------------------------------------------------------------------------------+
|                        Synthesis & Intelligence Layer                             |
|          (ProfileEnricher, CorrelationGraph, Contradiction Engine)                |
+-----------------------------------------------------------------------------------+
                                         ^
                                         | Enriched Findings & Evidence
+-----------------------------------------------------------------------------------+
|                         Adapter & Extraction Layer                                |
|        (BaseUsernameModule, HtmlMetadataExtractor, ExifEngine, CTI)               |
+-----------------------------------------------------------------------------------+
                                         ^
                                         | Anti-SSRF SafeAsyncTransport
+-----------------------------------------------------------------------------------+
|                           Target Sources & Public Web                             |
|          (GitHub, GitLab, Gravatar, WHOIS, DNS, Threat Feeds, Open Web)          |
+-----------------------------------------------------------------------------------+
```

### 2.1 Extraction Engine (`html_extractor.py`)
- **OpenGraph & Twitter Card Extraction**: Reads `og:title`, `og:description`, `og:image`, `twitter:creator`, and schema.org microdata from public profile HTML.
- **Safe HTML Scraping**: Enforces strict size limits (512 KB), timeout boundaries (10 seconds), and sanitizes text to eliminate malicious injections or XSS.
- **Microformat Parsing**: Extracts location tags, publication dates, and account badges.

### 2.2 Forensic Normalization & Synthesis (`profile_enricher.py`)
- **Primary Attribute Consensus**: Calculates confidence scores across multiple sources to determine the subject's primary display name, most likely geographic location, and dominant online persona.
- **Contradiction Detection**: Surfaces spatial and temporal discrepancies (e.g., account created in 2011 claiming current location in Tokyo while another concurrent source shows London).
- **Public Timeline Synthesis**: Aggregates account creation dates, commit activity, profile modifications, and public events into an ordered chronological timeline.
- **Media Asset Cataloging**: Preserves public avatars, cover photos, and banners with explicit content types, source attribution, and sha256 checksums.

### 2.3 Evidentiary Integrity & Provenance
Every extracted attribute carries:
1. `source`: Platform and module that extracted the data (e.g. `GitHub`, `GitLab`, `Gravatar`).
2. `confidence`: Calibrated certainty rating (`low`, `medium`, `high`).
3. `extraction_method`: Mechanism used (`api_public`, `html_metadata`, `declared`, `inferred`).
4. `evidence_hash`: Deterministic SHA-256 fingerprint generated from `[source + field + value + timestamp]`.
5. `retrieved_at`: ISO-8601 UTC timestamp recording exact time of collection.

---

## 3. Supported Sources & Capabilities

| Platform | Primary Extraction Method | Extracted Fields | Operational Status |
| :--- | :--- | :--- | :--- |
| **GitHub** | Public REST API (`/users/{u}`) | Display Name, Bio, Avatar, Location, Company, Blog, Follower Count, Created At | Active |
| **GitLab** | Public REST API (`/api/v4/users`) | Display Name, Avatar URL, Web URL, User State, Account ID | Active |
| **Gravatar** | Unauthenticated JSON Hash Profile | Display Name, Preferred Username, About Me, Avatars, Verified Accounts | Active |
| **Domain Intel** | RDAP / WHOIS + Safe HTML Scraper | Registrar, Expiration, Name Servers, OpenGraph Metadata, Site Title | Active |
| **EXIF Engine** | Forensic Binary Parsing | Camera Model, Lens, Capture Date, GPS DMS to Decimal, Satellite Imagery Links | Active |
| **CTI Engine** | Passive Feed Matching | MITRE ATT&CK Recon TTPs, Malicious TLDs, Disposable Domains, C2 IPs | Active |

---

## 4. Legal, Ethical, and Security Boundaries

1. **Strictly Lawful Public Data**: OpenTrace exclusively queries publicly available endpoints, public APIs, and open web pages.
2. **Anti-SSRF Protection**: All outbound network traffic flows through `SafeAsyncTransport` preventing private subnet traversal (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `127.0.0.0/8`, cloud metadata IPs `169.254.169.254`).
3. **No Credential Abuse or Scraping Walls**: The engine respects HTTP `403` / `429` / robots policies and never executes CAPTCHA bypass or session hijacking.
4. **Local AI Verification**: Ollama analysis operates completely on the local host with strict privacy boundary; no investigation data leaves the machine.
