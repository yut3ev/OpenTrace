"""Common enumerations and base schemas shared across the API."""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel


class TargetType(StrEnum):
    """Types of investigation targets."""

    username = "username"
    email = "email"
    phone = "phone"
    name = "name"
    web = "web"
    ip = "ip"


class FindingStatus(StrEnum):
    """Status of a single finding from a module."""

    found = "found"
    not_found = "not_found"
    unknown = "unknown"
    info = "info"
    error = "error"


class InvestigationStatus(StrEnum):
    """Lifecycle status of an investigation."""

    queued = "queued"
    running = "running"
    completed = "completed"
    partial = "partial"
    failed = "failed"
    cancelled = "cancelled"


class SourceStatus(StrEnum):
    """Granular execution status of a specific source adapter."""

    registered = "registered"
    queued = "queued"
    running = "running"
    succeeded = "succeeded"
    no_match = "no_match"
    rate_limited = "rate_limited"
    blocked = "blocked"
    unavailable = "unavailable"
    error = "error"
    skipped = "skipped"


class VerificationStatus(StrEnum):
    """Evidence verification status for a match."""

    verified = "verified"
    unverified = "unverified"
    ambiguous = "ambiguous"
    candidate = "candidate"


class Confidence(StrEnum):
    """Confidence level for a finding."""

    none = "none"
    low = "low"
    medium = "medium"
    high = "high"


class AttributeVisibility(StrEnum):
    """Visibility classification of an extracted profile attribute."""

    public = "public"
    publicly_indexed = "publicly_indexed"
    declared = "declared"
    inferred = "inferred"


class TimestampKind(StrEnum):
    """Classification of event and activity timestamps."""

    actual_creation = "actual_creation"
    source_timestamp = "source_timestamp"
    first_observed = "first_observed"
    data_collected = "data_collected"


class ExtractionMethod(StrEnum):
    """Method utilized to collect the specific attribute or event."""

    official_api = "official_api"
    json_api = "json_api"
    opengraph = "opengraph"
    json_ld = "json_ld"
    html_metadata = "html_metadata"
    dns_record = "dns_record"
    cert_transparency = "cert_transparency"
    heuristics = "heuristics"
    declared = "declared"


class AttributeStatus(StrEnum):
    """Verification and availability status for an extracted attribute."""

    verified = "verified"
    observed = "observed"
    inferred = "inferred"
    conflicting = "conflicting"
    unavailable = "unavailable"
    not_exposed = "not_exposed"
    restricted = "restricted"
    failed = "failed"


class ErrorDetail(BaseModel):
    """Structured error detail."""

    code: str
    message: str
    request_id: str | None = None


class ErrorResponse(BaseModel):
    """Standard API error response."""

    error: ErrorDetail
