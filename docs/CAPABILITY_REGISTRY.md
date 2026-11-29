# Capability Registry & Adapter Matrix

## 1. Overview

OpenTrace uses a centralized **Capability Registry** (`src/opentrace/core/capabilities.py`) to decouple investigation orchestration from individual module implementations. 

The registry tracks every source adapter's operational status, extraction fidelity, rate limits, required permissions, and legal compliance bounds.

---

## 2. Operational Health States

Every adapter in the registry is tagged with a real-time operational status:
- **`active`**: Operational and delivering validated results against public live endpoints.
- **`degraded`**: Experiencing intermittent rate limiting or upstream schema alterations; fallback extraction mechanisms engaged.
- **`broken`**: Upstream service blocked public queries or instituted a mandatory login wall; gracefully bypassed during automated runs.
- **`deprecated`**: Superseded by a more modern API or source provider.

---

## 3. Comprehensive Module Capability Matrix

| Module ID | Category | Primary Target | Deep Extraction Fields | Auth Required | Health Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `username_github` | SOCMINT / Code | Username | Display Name, Bio, Avatar, Location, Company, Blog, Follower Count, Created At | None | `active` |
| `username_gitlab` | SOCMINT / Code | Username | Display Name, Avatar, Web URL, User State, Account ID | None | `active` |
| `username_gravatar` | Identity / Hash | Username / Email | Preferred Name, About Me, Avatars, Linked Verified Accounts | None | `active` |
| `username_wappalyzer` | Web Footprint | Domain / Host | Technologies, CMS, CDN, Web Frameworks, Analytics | None | `active` |
| `domain_intel` | DNS / WHOIS | Domain | Registrar, DNS Records, Expiration, OpenGraph Title, Description, Favicon | None | `active` |
| `extended_phone` | Telecom | Phone Number | E.164 Normalization, Country, Carrier, Line Type, Geocoding | None | `active` |
| `name_intel` | Identity / Name | Full Name | Transliterations, Aliases, Cross-Platform Profiles, High-Confidence Matches | None | `active` |
| `cti_threat_intel` | CTI / Threat | IP / Domain / Hash | MITRE ATT&CK Recon TTPs, Malicious TLDs, Disposable Domains, C2 IPs | None | `active` |
| `exif_forensics` | GEOINT | Images / Media | GPS Coordinates, Decimal Lat/Long, Camera Make/Model, Software, Satellite Links | None | `active` |
| `case_management` | Forensics | Cases / Targets | Multi-Target Cases, Pinned Evidence, Custody Records, Timeline Events | None | `active` |
| `continuous_monitoring` | Monitoring | Target Watchlist | Snapshot Diff Detection, Alert Deduplication, Request Budgets | None | `active` |
| `ai_analyst` | Local AI | Any Investigation | Evidentiary Citations (`[Evidence #ID]`), Contradiction Reasoning, Heuristic Fallback | Local Ollama | `active` |

---

## 4. Capability Flags

Adapters declare boolean capabilities:
- `can_extract_bio`: Capability to extract biographical notes or descriptions.
- `can_extract_avatar`: Ability to discover and return direct avatar image URLs.
- `can_extract_location`: Ability to locate public geographic self-declarations.
- `can_extract_timeline`: Ability to extract historical creation or activity events.
- `supports_streaming`: Capable of yielding partial findings asynchronously.
