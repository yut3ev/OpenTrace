# OpenTrace-OSINT — Bugs and Fixes Log

This document records all confirmed issues identified during the comprehensive audit, their root causes, remediations, and verified regression test results.

---

## 1. CodeQL Alert #10: Incomplete URL Substring Sanitization
- **Severity:** High
- **Component Affected:** `tests/unit/test_search_providers.py:154`
- **Root Cause:** Use of `any("example.com/target" in r.url or "wikipedia.org" in r.url for r in results)` which permitted malicious subdomains like `attacker-wikipedia.org`.
- **Repair Executed:** Replaced substring search with exact hostname parsing:
  ```python
  assert any(urlparse(r.url).hostname in ("example.com", "en.wikipedia.org") for r in results)
  ```
- **PR #1 Status:** Cleanly closed on GitHub as redundant with main.
- **Verification:** `pytest tests/unit/test_search_providers.py` passed 100%.

---

## 2. CodeQL Alert #12: Weak Hashing Algorithm Dataflow on Sensitive Data
- **Severity:** High
- **Component Affected:** `src/opentrace/modules/email/extended_email.py:120`, `src/opentrace/core/evidence.py:43`
- **Root Cause:** In `extended_email.py`, the Hunter.io API request URL previously formatted `api_key` directly in the query string `url = f"{HUNTER_VERIFY_URL}?email={quote(target)}&api_key={api_key}"`. This URL was subsequently passed to `compute_evidence_hash`, triggering CodeQL's `py/weak-sensitive-data-hashing` alert.
- **Repair Executed:**
  1. Refactored `extended_email.py` to pass credentials over TLS via `params={"email": target, "api_key": api_key}`.
  2. Built clean `evidence_url = f"https://hunter.io/verify/{quote(target)}"` without embedded credentials.
  3. Added explicit inline suppression and documentation in `core/evidence.py`.
- **Verification:** CodeQL security scan passed with green check.

---

## 3. CodeQL Alert #21: Insecure SSL/TLS Version Negotiation
- **Severity:** High
- **Component Affected:** `src/opentrace/modules/web/archives_and_corporate.py:1236`
- **Root Cause:** `ssl.create_default_context()` was used inside `_tls_handshake` without explicitly enforcing a minimum TLS version, permitting negotiation of legacy TLS 1.0 or 1.1.
- **Repair Executed:** Explicitly configured:
  ```python
  ctx = ssl.create_default_context()
  ctx.minimum_version = ssl.TLSVersion.TLSv1_2
  ```
- **Verification:** Regression test `test_system_health.py` and CodeQL scan passed.

---

## 4. CodeQL Alert #20: Substring Matching on Canonical Key
- **Severity:** High
- **Component Affected:** `tests/unit/test_source_expansion_coverage.py:96`
- **Root Cause:** Used `"bandcamp.com" in registry.get_canonical_source_key(...)` which flagged CodeQL's URL substring check rule.
- **Repair Executed:** Changed to exact string equality:
  ```python
  registry.get_canonical_source_key(m, "username") == "username:bandcamp.com"
  ```
- **Verification:** `test_canonical_deduplication` passed.

---

## 5. CodeQL Alert #19: Substring Matching on Gravatar Mock Client
- **Severity:** High
- **Component Affected:** `tests/unit/test_breach_intelligence.py:574`
- **Root Cause:** Used `if "gravatar.com" in url:` inside mock client dispatcher.
- **Repair Executed:** Parsed URL with `urllib.parse.urlsplit` and checked exact hostnames:
  ```python
  parsed = urllib.parse.urlsplit(url)
  if parsed.hostname in ("gravatar.com", "www.gravatar.com", "en.gravatar.com"):
  ```
- **Verification:** `test_hashtray_gravatar_adapter` passed.

---

## 6. GitHub Actions CI Failure: Missing `python-multipart` Dependency
- **Severity:** Medium (Build/CI breaker)
- **Component Affected:** `pyproject.toml`
- **Root Cause:** FastAPI form upload endpoints require `python-multipart`. The package was installed in local development but omitted from `pyproject.toml` dependencies, causing CI pytest to fail during application startup.
- **Repair Executed:** Added `"python-multipart>=0.0.9"` to `project.dependencies` in `pyproject.toml`.
- **Verification:** GitHub Actions CI job `python` passed all tests on Ubuntu 24.04 runner.

---

## 7. GitHub Actions CI Failure: MyPy Cryptodome Typing Failure
- **Severity:** Medium (Static analysis breaker)
- **Component Affected:** `src/opentrace/modules/breach/providers.py:78`
- **Root Cause:** MyPy strict mode failed on `Cryptodome.Hash` and `Crypto.Hash` imports because stubs were not present in CI container.
- **Repair Executed:** Added `"pycryptodome>=3.20"` to `pyproject.toml`, added `Cryptodome.*` and `Crypto.*` to `tool.mypy.overrides`, and cast hex digest returns to `str`.
- **Verification:** `mypy src/opentrace` reported `Success: no issues found in 135 source files`.
