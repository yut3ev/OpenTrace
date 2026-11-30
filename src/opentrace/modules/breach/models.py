"""Models, enums, secret masking, and HMAC deduplication for Breach Intelligence."""

from __future__ import annotations

import enum
import hashlib
import hmac
import os
import uuid
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, Field


class BreachSearchType(enum.StrEnum):
    email = "email"
    username = "username"
    name = "name"
    phone = "phone"
    ip = "ip"
    domain = "domain"


class ProviderAvailability(enum.StrEnum):
    operational = "operational"
    missing_api_key = "missing_api_key"
    invalid_api_key = "invalid_api_key"
    rate_limited = "rate_limited"
    unavailable = "unavailable"
    unsupported = "unsupported"
    disabled = "disabled"
    configuration_error = "configuration_error"
    # Backward-compatible aliases
    configured = "operational"
    unsupported_search_type = "unsupported"
    temporarily_unavailable = "unavailable"


class BreachVerificationStatus(enum.StrEnum):
    confirmed_source_match = "confirmed_source_match"
    reported_exposure = "reported_exposure"
    unverified_claim = "unverified_claim"
    no_match = "no_match"
    provider_unavailable = "provider_unavailable"
    search_type_unsupported = "search_type_unsupported"


class IPObservationKind(enum.StrEnum):
    public_ip_reputation = "public_ip_reputation"
    breach_reported_ip = "breach_reported_ip"
    historical_incident_metadata = "historical_incident_metadata"
    provider_ip_observation = "provider_ip_observation"


def mask_identifier(value: str, search_type: BreachSearchType) -> str:
    """Mask personal identifiers before logging or storing audit trails."""
    s = value.strip()
    if not s:
        return ""
    if search_type == BreachSearchType.email and "@" in s:
        local, dom = s.split("@", 1)
        prefix = local[:2] if len(local) > 2 else local[:1]
        return f"{prefix}***@{dom}"
    if len(s) <= 4:
        return s[0] + "***"
    return f"{s[:2]}***{s[-2:]}"


def compute_search_hmac(value: str, search_type: BreachSearchType) -> str:
    """Compute a keyed HMAC-SHA256 fingerprint for deduplication without raw PII storage."""
    key = os.getenv("OPENTRACE_BREACH_HMAC_KEY", "opentrace-breach-hmac-v1").encode("utf-8")
    payload = f"{search_type.value}:{value.strip().lower()}".encode()
    return hmac.new(key, payload, hashlib.sha256).hexdigest()[:24]


class BreachProvider(BaseModel):
    provider_id: str
    name: str
    supported_search_types: list[BreachSearchType]
    requires_api_key: bool
    env_key_name: str | None = None
    free_tier_available: bool = False
    pricing_note: str = ""
    availability: ProviderAvailability = ProviderAvailability.missing_api_key
    enabled: bool = True
    limitations: list[str] = Field(default_factory=list)


class BreachSourceReference(BaseModel):
    provider_id: str
    provider_name: str
    reference_url: str | None = None
    retrieved_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class BreachIncident(BaseModel):
    incident_id: str = Field(default_factory=lambda: f"inc-{uuid.uuid4().hex[:10]}")
    breach_name: str
    affected_organization: str | None = None
    affected_domain: str | None = None
    incident_date: str | None = None
    indexed_date: str | None = None
    exposed_data_categories: list[str] = Field(default_factory=list)
    reported_record_count: int | None = None
    risk_classification: str | None = None
    verification_status: BreachVerificationStatus = BreachVerificationStatus.reported_exposure
    confidence: str = "medium"
    source_references: list[BreachSourceReference] = Field(default_factory=list)


class ExposureFinding(BaseModel):
    finding_id: str = Field(default_factory=lambda: f"exp-{uuid.uuid4().hex[:10]}")
    provider_id: str
    provider_name: str
    breach_name: str
    affected_domain: str | None = None
    incident_date: str | None = None
    indexed_date: str | None = None
    exposed_data_categories: list[str] = Field(default_factory=list)
    reported_record_count: int | None = None
    verification_status: BreachVerificationStatus = BreachVerificationStatus.reported_exposure
    risk_classification: str | None = None
    confidence: str = "medium"
    provider_response_status: str = "succeeded"
    source_reference: str | None = None
    visibility: str = "public"  # public vs authorized
    ip_observation_kind: IPObservationKind | None = None
    is_identity_confirmed: bool = False
    retrieved_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class BreachSearchProviderRun(BaseModel):
    provider_id: str
    provider_name: str
    status: str  # succeeded, no_match, skipped, rate_limited, error, unsupported
    availability: ProviderAvailability
    reason: str = ""
    findings_count: int = 0
    duration_ms: float = 0.0


class BreachSearchRequest(BaseModel):
    query: str = Field(..., min_length=1, max_length=254)
    search_type: BreachSearchType = BreachSearchType.email
    domain_authorized: bool = False
    authorization_purpose: str | None = None
    providers: list[str] | None = None


class PasswordKAnonRequest(BaseModel):
    query_text: str = Field(
        default="",
        max_length=256,
        description="Candidate string or 10-hex character SHA3-512 prefix for k-anonymity",
    )
    password: str | None = Field(
        default=None,
        max_length=256,
        description="Backward-compatible alias for query_text",
    )

    def get_query(self) -> str:
        q = (self.query_text or self.password or "").strip()
        if not q:
            raise ValueError("Query text cannot be empty.")
        return q


class BreachSearch(BaseModel):
    search_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    user_id: str | None = None
    masked_query: str
    query_hmac: str
    search_type: BreachSearchType
    normalized_query: str
    ip_version: int | None = None
    authorization_scope: str = "public_personal"  # public_personal vs authorized_organizational
    authorization_purpose: str | None = None
    status: str = "completed"
    execution_state: str = Field(
        default="completed_no_exposure",
        description="Distinct search state: idle, validating, running, partial, completed_found, completed_no_exposure, completed_no_compatible, completed_all_failed, completed_rate_limited, cancelled",
    )
    providers_queried: int = 0
    successful_providers: int = 0
    failed_providers: int = 0
    provider_runs: list[BreachSearchProviderRun] = Field(default_factory=list)
    incidents: list[BreachIncident] = Field(default_factory=list)
    findings: list[ExposureFinding] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class BreachReport(BaseModel):
    report_id: str = Field(default_factory=lambda: f"rep-{uuid.uuid4().hex[:8]}")
    search_id: str
    generated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    format: str = "json"
    summary: dict[str, Any] = Field(default_factory=dict)
