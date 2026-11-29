# OpenTrace Source Adapter Development Guide

## 1. Overview

OpenTrace uses a modular adapter architecture designed for high-throughput, bounded-concurrency intelligence gathering across public sources. All source adapters must adhere to strict principles of **cryptographic provenance, honest status reporting, and anti-SSRF network safety**.

---

## 2. Mandatory Architectural Constraints

When creating or updating an OSINT adapter in OpenTrace:

1. **Zero Paid APIs:** Adapters must function exclusively using lawful, public, zero-cost endpoints or public datasets.
2. **Strict Anti-SSRF Compliance:** All outbound HTTP requests **must** be executed through `create_safe_client()` and validate target URLs via `validate_safe_url()`. Direct use of `httpx.Client()` or raw `requests` without SSRF redirect hooks is strictly forbidden.
3. **Evidence-First Provenance:** Every finding must record raw response status codes, observation timestamps, canonical target references, and cryptographic evidence hashes computed via `compute_evidence_hash()`.
4. **Honest Status Taxonomy:**
   - Use `FindingStatus.found` only when verified presence is positively established.
   - Use `FindingStatus.not_found` when the profile or resource is cleanly absent.
   - Never classify HTTP 429 (`rate_limited`), HTTP 403 (`blocked`), or network timeouts (`unavailable`) as `not_found` or `no_match`.
5. **No Subprocess Invocations:** Do not shell out to external CLI binaries (e.g. `subprocess.run(["sherlock", ...])`). Ingest open datasets or implement native HTTP requests directly.

---

## 3. Creating a Username Adapter

For web platforms that check username existence via HTTP endpoints, inherit from `BaseUsernameAdapter`:

```python
from opentrace.api.schemas.common import TargetType
from opentrace.modules.base import BaseUsernameAdapter, ModuleMetadata


class MyNewPlatformAdapter(BaseUsernameAdapter):
    url_pattern = "https://example.com/u/{username}"
    profile_url_pattern = "https://example.com/u/{username}"
    soft_404_indicators = ["User not found", "Profile is unavailable", "404 Error"]
    positive_indicators = ["User Profile", "Joined:"]

    @property
    def metadata(self) -> ModuleMetadata:
        return ModuleMetadata(
            id="username.mynewplatform",
            name="MyNewPlatform",
            version="1.0.0",
            supported_targets=[TargetType.username],
            source_name="MyNewPlatform Public Profiles",
            source_url="https://example.com",
            description="Detects public profile existence on MyNewPlatform.",
            category="social",
            access_type="public_web",
            is_free=True,
            requires_api_key=False,
            timeout=8.0,
        )
```

---

## 4. Creating a Custom OSINT Module

For multi-endpoint or non-username intelligence (e.g., DNS, blockchain, scholarly APIs), inherit directly from `OSINTModule`:

```python
import uuid
from datetime import datetime, UTC
from typing import Any
from opentrace.api.schemas.common import (
    TargetType,
    FindingStatus,
    SourceStatus,
    Confidence,
    VerificationStatus,
)
from opentrace.core.evidence import compute_evidence_hash
from opentrace.core.ssrf import create_safe_client, validate_safe_url
from opentrace.modules.base import OSINTModule, ModuleMetadata


class CustomIntelModule(OSINTModule):
    @property
    def metadata(self) -> ModuleMetadata:
        return ModuleMetadata(
            id="category.my_intel_source",
            name="Custom Intel Source",
            version="1.0.0",
            supported_targets=[TargetType.email],
            source_name="Public Registry",
            source_url="https://registry.example.org",
            description="Interrogates public open registry for key indicators.",
            category="email",
            access_type="public_web",
            is_free=True,
            requires_api_key=False,
            timeout=6.0,
        )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        inv_id = (context or {}).get("investigation_id", "")
        url = f"https://registry.example.org/api/check?q={target}"
        validate_safe_url(url)

        findings = []
        async with create_safe_client(timeout=self.metadata.timeout) as client:
            resp = await client.get(url)
            if resp.status_code == 200:
                findings.append(
                    {
                        "id": str(uuid.uuid4()),
                        "investigation_id": inv_id,
                        "module_id": self.metadata.id,
                        "source_id": self.metadata.id,
                        "source_name": self.metadata.source_name,
                        "target_type": TargetType.email.value,
                        "search_type": TargetType.email.value,
                        "matched_identifier": target,
                        "observed_at": datetime.now(UTC),
                        "source_url": url,
                        "status": FindingStatus.found.value,
                        "source_status": SourceStatus.succeeded.value,
                        "verification_status": VerificationStatus.verified.value,
                        "title": f"Public Registration on {self.metadata.name}",
                        "evidence": resp.text[:500],
                        "confidence": Confidence.high.value,
                        "confidence_reasons": ["Direct public index response"],
                        "data": resp.json(),
                        "evidence_hash": compute_evidence_hash(
                            target, resp.status_code, resp.text[:200]
                        ),
                    }
                )
        return findings
```

---

## 5. Registering the Module

Register newly developed modules in `src/opentrace/modules/registry.py` inside `_populate_default_modules()` to make them available across the API, CLI, and Web Dashboard.
