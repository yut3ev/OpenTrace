# OpenTrace-OSINT — Security Audit Report

## 1. Security Architecture & Threat Model

OpenTrace-OSINT processes untrusted external data from diverse public web sources, social networks, domain registrars, and certificate transparency logs. This requires defense-in-depth against malicious payloads, SSRF, remote code execution, and credential leakage.

---

## 2. Security Controls & Evaluation

### 2.1 SSRF (Server-Side Request Forgery) Defense
- **Implementation:** `src/opentrace/core/ssrf.py`
- **Audit Outcome:** **SECURE**
- **Protections Enforced:**
  - Loopback addresses (`127.0.0.1`, `::1`, `localhost`) strictly blocked.
  - Private IPv4 ranges (RFC 1918: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) blocked.
  - Link-local and cloud metadata addresses (`169.254.169.254`, `metadata.google.internal`, `instance-data`) blocked.
  - Internal host suffixes (`.internal`, `.local`, `.lan`, `.corp`, `.intranet`) rejected.
  - Hook integration: `ssrf_request_hook` attached to `httpx.AsyncClient` validates every outgoing request and every redirect hop before execution.

### 2.2 Sensitive Data & Credential Redaction
- **Implementation:** `src/opentrace/core/evidence.py`, `src/opentrace/modules/breach/models.py`
- **Audit Outcome:** **SECURE**
- **Protections Enforced:**
  - `sanitize_url_for_evidence()` strips sensitive query parameters (`key`, `token`, `secret`, `password`, `auth`) before computing hashes or storing URLs.
  - Breach intelligence module enforces `redact_breach_payload()` to strip raw passwords, credential hashes, auth tokens, session cookies, and personal identity documents.
  - Only incident metadata (breach title, date, affected data classes, and remediation guidance) is retained.

### 2.3 Cryptographic Integrity & Evidence Provenance
- **Implementation:** `src/opentrace/core/evidence.py`
- **Audit Outcome:** **SECURE**
- **Protections Enforced:**
  - Uses HMAC-SHA256 with an internal pepper key to compute a 16-hex deterministic fingerprint for evidence deduplication and tamper detection.
  - CodeQL alert #12 remediated by eliminating secret dataflows into hash arguments.

### 2.4 SQL Injection Protection
- **Implementation:** `src/opentrace/core/case_management.py`, `src/opentrace/modules/breach/providers.py`
- **Audit Outcome:** **SECURE**
- **Protections Enforced:**
  - Zero raw string formatting (`f"SELECT ... {input}"`) used in SQL operations.
  - All queries use parameterized placeholders (`?`) with tuple binding.

### 2.5 Cross-Site Scripting (XSS) & Content Security
- **Implementation:** `frontend/src/`, `src/opentrace/core/html_extractor.py`
- **Audit Outcome:** **SECURE**
- **Protections Enforced:**
  - React JSX handles automatic context-aware HTML escaping for all finding titles, URLs, and descriptions.
  - `html_extractor.py` unescapes HTML entities during parsing but strips active script tags (`<script>...</script>`) and event handlers.

### 2.6 Path Traversal & Safe File Handling
- **Implementation:** `src/opentrace/core/exif_engine.py`, `src/opentrace/api/routes/exports.py`
- **Audit Outcome:** **SECURE**
- **Protections Enforced:**
  - Uploaded image paths and export files are validated against temporary storage roots using `Path.resolve()`.
  - Non-image MIME types are rejected before EXIF parsing.

### 2.7 Transport Layer Security (TLS 1.2+ Enforcement)
- **Implementation:** `src/opentrace/modules/web/archives_and_corporate.py`
- **Audit Outcome:** **SECURE**
- **Protections Enforced:**
  - Explicit configuration of `ctx.minimum_version = ssl.TLSVersion.TLSv1_2` prevents downgrading to obsolete or vulnerable protocol versions (TLS 1.0, TLS 1.1, SSLv3).

---

## 3. CodeQL & Static Analysis Summary

| Alert ID | Rule Description | Severity | Remediation State |
| :--- | :--- | :--- | :--- |
| **#10** | Incomplete URL substring sanitization | High | **RESOLVED** (Exact hostname parsing) |
| **#12** | Broken/weak cryptographic hashing on sensitive data | High | **RESOLVED** (API key removed from URL) |
| **#19** | Incomplete URL substring sanitization | High | **RESOLVED** (urlsplit exact host match) |
| **#20** | Incomplete URL substring sanitization | High | **RESOLVED** (Exact canonical key check) |
| **#21** | Use of insecure SSL/TLS version | High | **RESOLVED** (TLS 1.2 minimum enforced) |
