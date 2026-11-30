# OpenTrace — Breach Intelligence & Exposure Analysis Delivery Report

## 1. Executive Summary
Implemented a first-class, metadata-only **Breach Intelligence & Exposure Analysis** module across OpenTrace's backend, orchestration layer, storage backends (SQLite, PostgreSQL, Memory), FastAPI routes, Typer CLI, and React/TypeScript frontend on local branch `feature/breach-intelligence-module`.

## 2. Evaluated Repositories & Technical Disposition

| Repository | License / Posture | Findings & Disposition |
| :--- | :--- | :--- |
| `Ekultek/WhatBreach` | Legacy / abandoned Python tool | Relied on deprecated or scraped endpoints and legacy breach APIs. **Not executed or bundled**; replaced with native safe OpenTrace adapters and explicit capability matrix. |
| `vflame6/leaker` | Modular Python breach-check framework | Evaluated its modular provider architecture (HIBP, Hudson Rock, LeakCheck, DeHashed, Intelligence X). Implemented native OpenTrace `BreachProviderAdapter` subclasses with strict credential redaction (`redact_breach_payload`) and SSRF protection (`create_safe_client`). |
| `XposedOrNot/XposedOrNot-Python` | Public API client / Apache-style | Evaluated XposedOrNot v1 endpoints. Implemented native `XposedOrNotAdapter` supporting free-tier email breach analytics (`/v1/breach-analytics`), authorized domain breaches (`/v1/domain-breaches/` with `XPOSEDORNOT_API_KEY`), `Retry-After` circuit breaker on HTTP 429, TTL caching, and SHA3-512 10-char prefix k-anonymity password checking (`passwords.xposedornot.com/api/v1/pass/anon/{prefix}`). |

## 3. Supported Search Types & Normalization
- `email`: Lowercased and syntax-validated.
- `username`: 2–64 valid identifier characters, no whitespace.
- `name`: Whitespace-normalized; always flagged with heuristic warning (`is_identity_confirmed=False`, `confidence="low"`).
- `phone`: Normalized to international E.164 format (`+...`).
- `ip`: Validated via Python `ipaddress` (IPv4 and IPv6); private, loopback, link-local, multicast, reserved, and unspecified addresses are rejected. Results distinguish public IP reputation from breach-reported IP metadata and never confirm personal identity.
- `domain`: Strictly requires `domain_authorized=True` and logs `authorization_scope="authorized_organizational"`.

## 4. Provider Capability Matrix
- `xposedornot` (XposedOrNot): `email`, `domain` (API key required for domain, free tier for email + k-anonymity password check)
- `hibp` (Have I Been Pwned): `email` (`HIBP_API_KEY`)
- `hudsonrock` (Hudson Rock): `email`, `username`, `domain`, `ip` (`HUDSONROCK_API_KEY` / free public tier)
- `leakcheck` (LeakCheck): `email`, `username`, `phone`, `domain` (`LEAKCHECK_API_KEY`)
- `dehashed` (DeHashed): `email`, `username`, `name`, `phone`, `ip`, `domain` (`DEHASHED_API_KEY`)
- `intelx` (Intelligence X): `email`, `domain`, `ip` (`INTELX_API_KEY`)

Unsupported search types are never substituted and never invoked against incompatible providers (`status="unsupported"`).

## 5. Security, Privacy & Redaction Controls
- **No Raw Credentials:** `redact_breach_payload` strips `password`, `hashed_password`, `pass`, `pwd`, `hash`, `salt`, `token`, `access_token`, `refresh_token`, `cookie`, `cookies`, `session`, `secret`, `api_key`, `raw_dump`, and `raw_record`.
- **No Raw PII Persistence:** Searches store `masked_query` (`mask_identifier`) and a keyed HMAC-SHA256 fingerprint (`compute_search_hmac`).
- **K-Anonymity:** Password checks transmit only the first 10 hex characters of the SHA3-512 digest.
- **Export Safety:** CSV exports prefix formula-trigger characters (`=`, `+`, `-`, `@`, `\t`, `\r`) with `'`, and HTML exports escape all dynamic values via `html.escape`.
- **Auth & Access Control:** All `/api/v1/breach/*` endpoints require `Depends(get_investigation_user)` and enforce per-user search ownership.

## 6. Architecture & Changed Files
- **Core Module:** `src/opentrace/modules/breach/__init__.py`, `models.py`, `providers.py`, `orchestrator.py`
- **Storage & Migration v3:** `src/opentrace/storage/migrations/runner.py`, `interface.py`, `memory.py`, `sqlite.py`, `postgres.py` (`breach_searches`, `breach_incidents`, `breach_findings`, `breach_provider_runs`)
- **API:** `src/opentrace/api/routes/breach.py`, mounted in `src/opentrace/api/app.py`
- **CLI:** `breach` command group (`providers`, `search`, `incidents`, `report`) in `src/opentrace/cli/main.py`
- **Frontend:** `frontend/src/types.ts`, `frontend/src/api/client.ts`, `frontend/src/pages/BreachIntelligence.tsx`, `frontend/src/components/Layout.tsx`, `frontend/src/App.tsx`
- **Tests:** `tests/unit/test_breach_intelligence.py`
