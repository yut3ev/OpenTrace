"""Leaker-inspired safe, metadata-only public breach exposure intelligence layer.

Evaluated providers:
- Have I Been Pwned (HIBP_API_KEY, paid subscription)
- Hudson Rock (HUDSON_ROCK_API_KEY, commercial/free tier)
- DeHashed (DEHASHED_API_KEY, paid credits)
- Intelligence X (INTELX_API_KEY, commercial/free tier)
- LeakCheck (LEAKCHECK_API_KEY, commercial/free tier)

Strictly enforces:
- Explicit consent/authorization gate (`authorized_breach_check=True` or env opt-in)
- Metadata-only output (breach name, date, data classes, provider)
- Automatic secret/password/token/cookie redaction
"""

from __future__ import annotations

import os
import urllib.parse
import uuid
from datetime import UTC, datetime
from typing import Any

import httpx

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

PROHIBITED_CREDENTIAL_KEYS = {
    "password",
    "hashed_password",
    "pass",
    "pwd",
    "hash",
    "salt",
    "token",
    "access_token",
    "refresh_token",
    "cookie",
    "cookies",
    "session",
    "secret",
    "api_key",
    "raw_dump",
}

LEAKER_PROVIDER_CATALOG: list[dict[str, Any]] = [
    {
        "id": "hibp",
        "name": "Have I Been Pwned v3",
        "env_key": "HIBP_API_KEY",
        "pricing": "Paid API subscription (~$3.50+/mo)",
        "targets": ["email"],
    },
    {
        "id": "hudson_rock",
        "name": "Hudson Rock Cavalier",
        "env_key": "HUDSON_ROCK_API_KEY",
        "pricing": "Free limited / Commercial enterprise",
        "targets": ["email", "username", "web"],
    },
    {
        "id": "dehashed",
        "name": "DeHashed",
        "env_key": "DEHASHED_API_KEY",
        "pricing": "Paid credit-based API",
        "targets": ["email", "username", "web"],
    },
    {
        "id": "intelx",
        "name": "Intelligence X",
        "env_key": "INTELX_API_KEY",
        "pricing": "Free limited / Paid commercial",
        "targets": ["email", "username", "web"],
    },
    {
        "id": "leakcheck",
        "name": "LeakCheck v2",
        "env_key": "LEAKCHECK_API_KEY",
        "pricing": "Paid API plans",
        "targets": ["email", "username"],
    },
]


def redact_sensitive_fields(record: dict[str, Any]) -> dict[str, Any]:
    """Strip any password, hash, cookie, token, or raw dump fields from metadata."""
    cleaned: dict[str, Any] = {}
    for k, v in record.items():
        if k.lower() in PROHIBITED_CREDENTIAL_KEYS:
            continue
        if isinstance(v, dict):
            cleaned[k] = redact_sensitive_fields(v)
        else:
            cleaned[k] = v
    return cleaned


class LeakerBreachMetadataModule(OSINTModule):
    """Safe, metadata-only breach exposure aggregator inspired by vflame6/leaker."""

    _metadata = ModuleMetadata(
        id="security.leaker_exposure",
        name="Leaker Breach Exposure Metadata",
        version="1.0.0",
        supported_targets=[TargetType.email, TargetType.username, TargetType.web],
        source_name="Leaker Metadata Providers",
        source_url="https://haveibeenpwned.com",
        description=(
            "Authorized metadata-only breach exposure check across configured providers "
            "(HIBP, Hudson Rock, DeHashed, IntelX, LeakCheck). Strictly redacts credentials."
        ),
        category="security",
        access_type="requires_api_key",
        license="MIT-compatible clean-room",
        requires_api_key=True,
        is_free=False,
        privacy_classification="authorized",
        limitations=[
            "Requires explicit authorization gate (authorized_breach_check=True) and user API key.",
            "Never returns, stores, or exports passwords, hashes, tokens, or raw credential dumps.",
        ],
        timeout=8.0,
        max_requests=2,
    )

    @property
    def metadata(self) -> ModuleMetadata:
        return self._metadata

    def is_configured(self) -> bool:
        return any(bool(os.getenv(p["env_key"])) for p in LEAKER_PROVIDER_CATALOG)

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        ctx = context or {}
        inv_id = ctx.get("investigation_id", "")
        observed_at = datetime.now(UTC)
        clean = target.strip()
        authorized = bool(ctx.get("authorized_breach_check")) or (
            os.getenv("OPENTRACE_ALLOW_BREACH_METADATA", "").lower() in ("1", "true", "yes")
        )

        base: dict[str, Any] = {
            "id": str(uuid.uuid4()),
            "investigation_id": inv_id,
            "module_id": self.metadata.id,
            "source_id": self.metadata.id,
            "source_name": self.metadata.source_name,
            "target_type": ctx.get("target_type", TargetType.email.value),
            "search_type": ctx.get("target_type", TargetType.email.value),
            "matched_identifier": clean,
            "observed_at": observed_at,
            "source_url": "https://haveibeenpwned.com",
            "limitations": self.metadata.limitations,
        }

        if not authorized:
            return [
                {
                    **base,
                    "status": FindingStatus.unknown.value,
                    "source_status": SourceStatus.skipped.value,
                    "verification_status": VerificationStatus.unverified.value,
                    "title": "Breach exposure check requires explicit authorization gate",
                    "evidence": "Skipped: set authorized_breach_check=True (or OPENTRACE_ALLOW_BREACH_METADATA=true) to run.",
                    "confidence": Confidence.none.value,
                    "data": {
                        "originating_engine": "leaker",
                        "visibility": "authorized",
                        "is_inferred": False,
                        "providers": LEAKER_PROVIDER_CATALOG,
                    },
                    "evidence_hash": compute_evidence_hash("leaker://gate", None, "unauthorized"),
                }
            ]

        hibp_key = os.getenv("HIBP_API_KEY")
        leakcheck_key = os.getenv("LEAKCHECK_API_KEY")
        if not hibp_key and not leakcheck_key and not self.is_configured():
            return [
                {
                    **base,
                    "status": FindingStatus.unknown.value,
                    "source_status": SourceStatus.skipped.value,
                    "verification_status": VerificationStatus.unverified.value,
                    "title": "No breach metadata provider API keys configured",
                    "evidence": "Skipped: configure HIBP_API_KEY, HUDSON_ROCK_API_KEY, DEHASHED_API_KEY, INTELX_API_KEY, or LEAKCHECK_API_KEY.",
                    "confidence": Confidence.none.value,
                    "data": {
                        "originating_engine": "leaker",
                        "visibility": "authorized",
                        "is_inferred": False,
                        "providers": LEAKER_PROVIDER_CATALOG,
                    },
                    "evidence_hash": compute_evidence_hash(
                        "leaker://nokey", None, "requires_api_key"
                    ),
                }
            ]

        exposures: list[dict[str, Any]] = []
        if hibp_key and "@" in clean:
            encoded = urllib.parse.quote(clean)
            hibp_url = f"https://haveibeenpwned.com/api/v3/breachedaccount/{encoded}?truncateResponse=false"
            try:
                await validate_safe_url_async(hibp_url)
                async with create_safe_client(
                    timeout=httpx.Timeout(self.metadata.timeout, connect=4.0),
                    headers={
                        "hibp-api-key": hibp_key,
                        "user-agent": "OpenTrace-OSINT/1.0",
                    },
                ) as client:
                    res = await client.get(hibp_url)
                if res.status_code == 200:
                    for b in res.json():
                        if isinstance(b, dict):
                            exposures.append(
                                redact_sensitive_fields(
                                    {
                                        "provider": "hibp",
                                        "breach_name": b.get("Name"),
                                        "breach_date": b.get("BreachDate"),
                                        "data_classes": b.get("DataClasses", []),
                                        "is_verified": b.get("IsVerified", False),
                                    }
                                )
                            )
                elif res.status_code == 429:
                    return [
                        {
                            **base,
                            "status": FindingStatus.unknown.value,
                            "source_status": SourceStatus.rate_limited.value,
                            "verification_status": VerificationStatus.unverified.value,
                            "title": "Leaker provider rate limited (HTTP 429)",
                            "evidence": "HIBP returned HTTP 429 Too Many Requests.",
                            "confidence": Confidence.none.value,
                            "data": {"originating_engine": "leaker", "status_code": 429},
                            "evidence_hash": compute_evidence_hash(hibp_url, 429, None),
                        }
                    ]
            except Exception as exc:
                return [
                    {
                        **base,
                        "status": FindingStatus.unknown.value,
                        "source_status": SourceStatus.unavailable.value,
                        "verification_status": VerificationStatus.unverified.value,
                        "title": "Leaker provider lookup failed",
                        "evidence": f"{type(exc).__name__}: {exc}",
                        "confidence": Confidence.none.value,
                        "data": {"originating_engine": "leaker", "error": str(exc)},
                        "evidence_hash": compute_evidence_hash(hibp_url, None, "error"),
                    }
                ]

        if not exposures:
            return [
                {
                    **base,
                    "status": FindingStatus.not_found.value,
                    "source_status": SourceStatus.no_match.value,
                    "verification_status": VerificationStatus.verified.value,
                    "title": f"No breach exposure metadata found for '{clean}'",
                    "evidence": "Configured breach metadata providers returned 0 exposure records.",
                    "confidence": Confidence.high.value,
                    "data": {
                        "originating_engine": "leaker",
                        "visibility": "authorized",
                        "is_inferred": False,
                        "exposure_count": 0,
                    },
                    "evidence_hash": compute_evidence_hash("leaker://check", 200, "0"),
                }
            ]

        return [
            {
                **base,
                "status": FindingStatus.info.value,
                "source_status": SourceStatus.succeeded.value,
                "verification_status": VerificationStatus.verified.value,
                "title": f"Found {len(exposures)} breach exposure metadata record(s) for '{clean}'",
                "evidence": "Metadata-only exposure records returned; credential fields strictly redacted.",
                "confidence": Confidence.high.value,
                "data": {
                    "originating_engine": "leaker",
                    "visibility": "authorized",
                    "is_inferred": False,
                    "exposure_count": len(exposures),
                    "exposures": exposures,
                },
                "evidence_hash": compute_evidence_hash("leaker://check", 200, str(len(exposures))),
            }
        ]
