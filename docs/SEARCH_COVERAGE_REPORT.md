# OpenTrace Search Coverage & Source Adapter Report

## 1. Executive Summary

As of OpenTrace v0.1.0 (with the Expanded OSINT Source Ecosystem), the platform orchestrates **155 active, registered public source adapters**. Every adapter operates with strictly zero paid API keys, adheres to bounded execution concurrency, and enforces cryptographic evidence tracking (`SHA-256`).

---

## 2. Category Distribution Matrix

| Investigation Category | Adapter Count | Target Modality | Primary Sources & Indicators |
|------------------------|---------------|-----------------|------------------------------|
| **Social & Communities** | 72 | `username` | GitHub, Reddit, Twitter/X, Mastodon, Medium, GitLab, StackOverflow, Dev.to, Discourse, Bandcamp, Letterboxd, Keybase, ArchiveOrg |
| **Developer & Tech Ecosystems** | 24 | `username`, `email` | PyPI, RubyGems, Docker Hub, crates.io, NPM, SourceForge, Kaggle, HuggingFace, LeetCode, HackerRank |
| **Media, Creative & Gaming** | 26 | `username` | Steam, Twitch, YouTube, Vimeo, SoundCloud, Spotify, Chess.com, Roblox, DeviantArt, Behance, Dribbble |
| **Name Intelligence & Public Records** | 8 | `name` | Multilingual Arabic/EN Transliteration Engine, Wikipedia MediaWiki API, Crossref Scholarly Index, OpenLibrary |
| **Email & Cryptographic Keyrings** | 10 | `email` | Gravatar, OpenPGP Key Servers, S/MIME Registries, Mailbox MX/SPF Telemetry |
| **Telephony & Carrier Metadata** | 7 | `phone` | ITU-T E.164 Specifications, National Numbering Plans, Carrier Allocations, Geo-Origin Encodings |
| **Passive Web, DNS & CT Logs** | 8 | `web` | Passive DNS (A, MX, TXT), Certificate Transparency (`crt.sh`), Security.txt Metadata, RDAP/WHOIS Public Data |
| **Total Registered Adapters** | **155** | Multi-Modal | **100% Lawful & Zero Cost** |

---

## 3. Investigation Profiles

Investigations can be executed with granular concurrency and time profiles:

| Profile | Target Audience | Module Selection Strategy | Execution Characteristics |
|---------|-----------------|---------------------------|---------------------------|
| `quick` | Triage / Real-time Analysts | Fast adapters with timeout ≤ 5.0 seconds | High throughput, sub-5-second total duration |
| `standard` | General Investigations (Default) | All standard public adapters for active target types | Balanced coverage, bounded concurrency |
| `deep` | Thorough Reconnaissance | Full 155-adapter suite + entity resolution + DNS CT expansion | Exhaustive search across all public namespaces |
| `selected` | Targeted Audits | Explicit user-supplied `modules` list | Strict boundary; runs only specified adapter IDs |
| `custom` | Programmatic Pipelines | Custom parameters and user-defined runtime bounds | Flexible integration via REST API and CLI |

---

## 4. Verification & Reproducibility

Every finding produced by any of the 155 adapters includes:
- `evidence_hash`: `SHA-256` digest of target, HTTP response code, and response payload snippet.
- `source_status`: Exact execution outcome (`succeeded`, `no_match`, `rate_limited`, `blocked`, `unavailable`, `skipped`).
- `verification_status`: Cryptographic provenance label (`verified`, `provisional`, `unverified`).
- `observed_at`: High-precision UTC timestamp.
