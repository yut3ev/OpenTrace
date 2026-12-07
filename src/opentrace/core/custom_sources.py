"""No-Code Custom OSINT Source Builder: Spec schema, Dynamic OSINTModule adapter, and JSON persistence."""

from __future__ import annotations

import json
import re
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal
from urllib.parse import quote

import httpx
from pydantic import BaseModel, Field, field_validator

from opentrace.api.schemas.common import (
    Confidence,
    FindingStatus,
    SourceStatus,
    TargetType,
    VerificationStatus,
)
from opentrace.core.evidence import compute_evidence_hash
from opentrace.core.ssrf import create_safe_client, validate_safe_url_async
from opentrace.modules.base import ModuleMetadata, OSINTModule

_DEFAULT_STORE_PATH = Path(".opentrace_custom_sources.json")
_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,60}$")


class CustomSourceSpec(BaseModel):
    """Declarative no-code definition of a custom OSINT website or JSON API source."""

    id: str = Field(
        ..., min_length=2, max_length=64, description="Unique slug (auto-prefixed custom.)"
    )
    name: str = Field(..., min_length=2, max_length=100)
    description: str = Field(default="Custom analyst-defined OSINT source", max_length=300)
    target_type: TargetType = Field(default=TargetType.username)
    category: str = Field(default="custom", max_length=40)
    url_template: str = Field(..., min_length=10, max_length=1000)
    method: Literal["GET", "POST"] = Field(default="GET")
    match_mode: Literal["status_200", "json_key", "regex", "text_contains"] = Field(
        default="status_200"
    )
    match_expression: str = Field(default="", max_length=300)
    absent_text: str = Field(default="", max_length=200)
    extract_fields: dict[str, str] = Field(default_factory=dict)
    headers: dict[str, str] = Field(default_factory=dict)
    enabled: bool = Field(default=True)

    @field_validator("id")
    @classmethod
    def _normalize_id(cls, v: str) -> str:
        clean = v.strip().lower()
        if not clean.startswith("custom."):
            clean = f"custom.{clean}"
        if not _SLUG_RE.match(clean):
            raise ValueError(
                "Source id must contain only lowercase letters, digits, '.', '_' or '-'."
            )
        return clean

    @field_validator("url_template")
    @classmethod
    def _validate_url_template(cls, v: str) -> str:
        s = v.strip()
        if not s.startswith(("http://", "https://")):
            raise ValueError("url_template must start with http:// or https://")
        if "{target}" not in s:
            raise ValueError("url_template must include the {target} placeholder")
        return s


def extract_json_dot_path(payload: Any, dot_path: str) -> Any:
    """Safely traverse a dot-separated path (e.g. 'data.user.name') inside a JSON object."""
    cur = payload
    for part in dot_path.strip().split("."):
        if not part:
            continue
        if isinstance(cur, dict):
            cur = cur.get(part)
        elif isinstance(cur, list) and part.isdigit():
            idx = int(part)
            cur = cur[idx] if 0 <= idx < len(cur) else None
        else:
            return None
        if cur is None:
            return None
    return cur


class DynamicCustomSourceModule(OSINTModule):
    """Runtime OSINTModule synthesized from a declarative CustomSourceSpec."""

    def __init__(self, spec: CustomSourceSpec) -> None:
        self.spec = spec
        self._meta = ModuleMetadata(
            id=spec.id,
            name=spec.name,
            version="1.0.0",
            supported_targets=[spec.target_type],
            source_name=spec.name,
            source_url=spec.url_template.replace("{target}", "example"),
            description=spec.description,
            category=spec.category or "custom",
            access_type="public_api" if spec.match_mode == "json_key" else "public_web",
            license="Custom",
            is_free=True,
            requires_api_key=False,
            timeout=10.0,
            max_requests=1,
            limitations=["Analyst-defined custom source; verify results against primary evidence."],
        )

    @property
    def metadata(self) -> ModuleMetadata:
        return self._meta

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        ctx = context or {}
        inv_id = str(ctx.get("investigation_id") or "")
        observed_at = datetime.now(UTC).isoformat()
        clean_target = target.strip()
        if not clean_target:
            return []

        encoded_target = quote(clean_target, safe="._@+-")
        url = self.spec.url_template.replace("{target}", encoded_target)
        await validate_safe_url_async(url)

        req_headers = {"User-Agent": "OpenTrace-OSINT/1.0"}
        for hk, hv in list(self.spec.headers.items())[:10]:
            if hk.lower() not in ("host", "content-length"):
                req_headers[str(hk)] = str(hv)

        client_kwargs: dict[str, Any] = {
            "timeout": httpx.Timeout(8.0, connect=4.0),
            "follow_redirects": True,
            "headers": req_headers,
        }
        if ctx.get("custom_source_transport") is not None:
            client_kwargs["transport"] = ctx["custom_source_transport"]

        try:
            async with create_safe_client(**client_kwargs) as client:
                if self.spec.method == "POST":
                    resp = await client.post(url)
                else:
                    resp = await client.get(url)
        except Exception:
            return []

        body_text = resp.text[:131072] if resp.text else ""
        if self.spec.absent_text and self.spec.absent_text.lower() in body_text.lower():
            return []

        json_payload: Any = None
        if self.spec.match_mode == "json_key" or resp.headers.get(
            "content-type", ""
        ).lower().startswith("application/json"):
            try:
                json_payload = resp.json()
            except Exception:
                json_payload = None

        matched = False
        if self.spec.match_mode == "status_200":
            matched = resp.status_code == 200
        elif self.spec.match_mode == "text_contains":
            matched = resp.status_code == 200 and (
                not self.spec.match_expression
                or self.spec.match_expression.lower() in body_text.lower()
            )
        elif self.spec.match_mode == "regex":
            if resp.status_code == 200 and self.spec.match_expression:
                try:
                    matched = bool(re.search(self.spec.match_expression, body_text, re.IGNORECASE))
                except re.error:
                    matched = False
        elif self.spec.match_mode == "json_key":
            if resp.status_code == 200 and json_payload is not None:
                if self.spec.match_expression:
                    val = extract_json_dot_path(json_payload, self.spec.match_expression)
                    matched = val is not None and val is not False and val != ""
                else:
                    matched = bool(json_payload)

        if not matched:
            return []

        extracted: dict[str, Any] = {
            "platform": self.spec.name,
            "profile_url": url,
            "custom_source_id": self.spec.id,
        }
        for field_name, expr in list(self.spec.extract_fields.items())[:12]:
            expr_s = str(expr).strip()
            if not expr_s:
                continue
            if json_payload is not None and not expr_s.startswith("re:"):
                val = extract_json_dot_path(json_payload, expr_s)
                if val is not None:
                    extracted[field_name] = val
            else:
                pat = expr_s[3:] if expr_s.startswith("re:") else expr_s
                try:
                    m = re.search(pat, body_text, re.IGNORECASE | re.DOTALL)
                    if m:
                        extracted[field_name] = (m.group(1) if m.groups() else m.group(0)).strip()[
                            :300
                        ]
                except re.error:
                    continue

        ev = f"Custom source '{self.spec.name}' matched '{clean_target}' at {url} (HTTP {resp.status_code})."
        return [
            {
                "id": f"{self.spec.id}-{abs(hash(clean_target)) % 10**8}",
                "investigation_id": inv_id,
                "module_id": self.spec.id,
                "source_id": self.spec.id,
                "source_name": self.spec.name,
                "source_url": url,
                "public_evidence_url": url,
                "target_type": self.spec.target_type.value,
                "matched_identifier": clean_target,
                "display_name": extracted.get("display_name"),
                "status": FindingStatus.found.value,
                "source_status": SourceStatus.succeeded.value,
                "verification_status": VerificationStatus.verified.value,
                "finding_type": "custom_source_match",
                "title": f"{self.spec.name}: {clean_target}",
                "evidence": ev,
                "observed_at": observed_at,
                "confidence": Confidence.high.value
                if self.spec.match_mode in ("json_key", "regex")
                else Confidence.medium.value,
                "evidence_hash": compute_evidence_hash(url, resp.status_code, ev),
                "data": extracted,
            }
        ]


def list_custom_sources(path: Path = _DEFAULT_STORE_PATH) -> list[CustomSourceSpec]:
    """Load all persisted custom source definitions from disk."""
    if not path.exists():
        return []
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, list):
            return []
        specs: list[CustomSourceSpec] = []
        for item in raw:
            if isinstance(item, dict):
                try:
                    specs.append(CustomSourceSpec.model_validate(item))
                except Exception:
                    continue
        return specs
    except Exception:
        return []


def _write_custom_sources(specs: list[CustomSourceSpec], path: Path = _DEFAULT_STORE_PATH) -> None:
    payload = [s.model_dump(mode="json") for s in specs]
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def save_custom_source(
    spec: CustomSourceSpec, path: Path = _DEFAULT_STORE_PATH
) -> CustomSourceSpec:
    """Create or update a custom source definition on disk."""
    specs = [s for s in list_custom_sources(path) if s.id != spec.id]
    specs.append(spec)
    _write_custom_sources(specs, path)
    return spec


def delete_custom_source(source_id: str, path: Path = _DEFAULT_STORE_PATH) -> bool:
    """Remove a custom source definition by ID."""
    norm = source_id.strip().lower()
    if not norm.startswith("custom."):
        norm = f"custom.{norm}"
    specs = list_custom_sources(path)
    remaining = [s for s in specs if s.id != norm]
    if len(remaining) == len(specs):
        return False
    _write_custom_sources(remaining, path)
    return True


async def run_custom_source_sandbox_test(
    spec: CustomSourceSpec,
    sample_target: str,
    *,
    transport: httpx.AsyncBaseTransport | None = None,
) -> dict[str, Any]:
    """Execute a live sandbox test of a CustomSourceSpec against a sample target."""
    mod = DynamicCustomSourceModule(spec)
    t0 = time.perf_counter()
    ctx: dict[str, Any] = {"investigation_id": "sandbox-test"}
    if transport is not None:
        ctx["custom_source_transport"] = transport
    findings = await mod.run(sample_target, ctx)
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    url_tested = spec.url_template.replace("{target}", quote(sample_target.strip(), safe="._@+-"))
    return {
        "source_id": spec.id,
        "sample_target": sample_target,
        "url_tested": url_tested,
        "matched": len(findings) > 0,
        "elapsed_ms": elapsed_ms,
        "findings": findings,
    }
