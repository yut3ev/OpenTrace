# Five Mandatory OSINT Integrations Report

**Branch:** `feature/source-expansion-coverage-upgrade`  
**Date:** 2026-11-30  

---

## 1. Integration Summary Matrix

| Project | Module ID(s) | Capabilities Integrated | Security & Privacy Controls |
| :--- | :--- | :--- | :--- |
| **Hashtray** (`soxoj/hashtray`) | `email.gravatar`, `username.hashtray_gravatar` | Gravatar SHA-256 profile lookup, metadata, avatar/links, email-to-Gravatar & username-to-Gravatar correlation | Inferred email candidates strictly separated (`is_inferred=True`, `verification_status="candidate"`) |
| **Leaker** (`vflame6/leaker`) | `security.leaker_exposure` | Metadata-only breach exposure checks across HIBP, Hudson Rock, DeHashed, IntelX, LeakCheck with pricing & key docs | Consent gate (`authorized_breach_check=True`), `redact_sensitive_fields()` strips passwords/tokens/cookies/dumps |
| **Blackbird** (`antoniaci/blackbird`) | `username.blackbird_dailymotion`, `username.blackbird_giphy`, `username.blackbird_rumble` | Unique platform discovery rules with redirect/soft-404 checks | Deduplicated against Maigret/Sherlock/WhatsMyName; no AI conclusions treated as verified facts |
| **User-Scanner** (`kaifcodec/user-scanner`) | `username.userscanner_peerlist`, `username.userscanner_slides` | Unique structured profile rules | No proxy rotation, no TLS spoofing, no unauthorized auto-pivoting |
| **MailAccess** (`KatrielMoses/MailAccess`) | `email.mailaccess_discovery` | Public domain email discovery + corporate pattern inference | Strictly public pages; zero password-reset/forgotten-password/SMTP probing |

---

## 2. Verification Results
- `python -m pytest tests/unit/test_five_osint_integrations.py tests/unit/test_new_email_modules.py -v`: **12 passed**
- `python -m mypy --config-file pyproject.toml src/opentrace`: **0 issues across 115 source files**
- `python -m ruff check .` & `ruff format --check .`: **All checks passed**
