"""Unified profile data model for multi-source intelligence representation.

Provides a normalized, extensible schema for representing discovered entities,
their attributes, provenance, observations, source references, and relationships
across heterogeneous OSINT data sources.
"""

from __future__ import annotations

import enum
import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


class EntityType(enum.StrEnum):
    """Types of investigatable entities."""

    person = "person"
    username = "username"
    email = "email"
    phone = "phone"
    domain = "domain"
    organization = "organization"
    website = "website"
    social_account = "social_account"


class VerificationState(enum.StrEnum):
    """Verification status for an attribute or relationship."""

    verified = "verified"
    observed = "observed"
    inferred = "inferred"
    conflicting = "conflicting"
    unavailable = "unavailable"
    not_exposed = "not_exposed"
    restricted = "restricted"
    failed = "failed"


class VisibilityClass(enum.StrEnum):
    """Data visibility classification."""

    public = "public"
    authorized = "authorized"
    internal = "internal"
    unknown = "unknown"


class ExtractionMethod(enum.StrEnum):
    """Method used to extract an attribute value."""

    api_public = "api_public"
    html_metadata = "html_metadata"
    declared = "declared"
    inferred = "inferred"
    dns_lookup = "dns_lookup"
    whois = "whois"
    manual = "manual"


class AdapterCapability(enum.StrEnum):
    """Explicit capability declarations for source adapters."""

    account_discovery = "account_discovery"
    profile_extraction = "profile_extraction"
    public_metadata = "public_metadata"
    public_activity = "public_activity"
    profile_media = "profile_media"
    account_creation_date = "account_creation_date"


class AttributeObservation(BaseModel):
    """A single observation of an attribute value from a specific source.

    Multiple observations of the same field from different sources are preserved.
    Conflicting values are never silently overwritten.
    """

    observation_id: str = Field(
        default_factory=lambda: uuid.uuid4().hex[:8],
        description="Unique observation identifier",
    )
    field_name: str = Field(..., description="Name of the attribute field")
    value: str = Field(..., description="Observed value")
    source_id: str = Field(..., description="Source adapter identifier")
    source_platform: str = Field(..., description="Platform name")
    source_url: str | None = Field(default=None, description="URL of source")
    collected_at: datetime = Field(..., description="UTC timestamp of collection")
    source_updated_at: datetime | None = Field(default=None, description="Upstream update time")
    extraction_method: ExtractionMethod = Field(default=ExtractionMethod.api_public)
    confidence: str = Field(default="medium", description="none/low/medium/high")
    verification_status: VerificationState = Field(default=VerificationState.observed)
    visibility: VisibilityClass = Field(default=VisibilityClass.public)
    evidence_id: str | None = Field(default=None, description="Reference to evidence record")
    evidence_hash: str | None = Field(default=None, description="Integrity hash")

    model_config = {"from_attributes": True}


class IntelligenceSource(BaseModel):
    """Registry entry for a source that contributed intelligence."""

    source_id: str = Field(..., description="Source adapter identifier")
    source_platform: str = Field(..., description="Platform name")
    source_url: str | None = Field(default=None)
    collection_method: str = Field(default="automated")
    collected_at: datetime | None = Field(default=None)
    http_status: int | None = Field(default=None)
    adapter_id: str | None = Field(default=None)
    adapter_version: str = Field(default="0.1.0")
    raw_artifact_ref: str | None = Field(default=None)
    artifact_hash: str | None = Field(default=None)
    extraction_metadata: dict[str, Any] = Field(default_factory=dict)

    model_config = {"from_attributes": True}


class ProfileRelationship(BaseModel):
    """A relationship between two profile entities.

    Relationships do not automatically merge identities. All relationships
    require explicit evidence and are conservatively labeled.
    """

    relationship_id: str = Field(
        default_factory=lambda: f"rel-{uuid.uuid4().hex[:8]}",
        description="Unique relationship identifier",
    )
    source_profile_id: str = Field(..., description="Source profile ID")
    target_profile_id: str = Field(..., description="Target profile ID")
    relation_type: str = Field(
        ...,
        description=(
            "SAME_USERNAME, LINKS_TO, OWNS_PUBLIC_WEBSITE, "
            "PUBLICLY_ASSOCIATED_WITH, POSSIBLE_MATCH, CONFLICTS_WITH"
        ),
    )
    confidence: str = Field(default="medium")
    evidence_ids: list[str] = Field(default_factory=list)
    created_at: datetime | None = Field(default=None)
    relationship_method: str = Field(default="automated_correlation")
    verification_status: VerificationState = Field(default=VerificationState.observed)
    basis: str = Field(default="")

    model_config = {"from_attributes": True}


class UnifiedProfile(BaseModel):
    """Unified profile representing a discovered entity across sources.

    All attribute fields are optional: a source that does not expose a field
    simply leaves it as None. Unavailable information is never fabricated.
    """

    profile_id: str = Field(..., description="Stable internal identifier")
    entity_type: EntityType = Field(default=EntityType.social_account)
    platform: str | None = Field(default=None)
    platform_account_id: str | None = Field(default=None)
    username: str | None = Field(default=None)
    display_name: str | None = Field(default=None)
    profile_url: str | None = Field(default=None)
    avatar_url: str | None = Field(default=None)
    biography: str | None = Field(default=None)
    location: str | None = Field(default=None)
    website: str | None = Field(default=None)
    social_links: list[str] = Field(default_factory=list)
    professional_info: dict[str, Any] = Field(default_factory=dict)
    statistics: dict[str, Any] = Field(default_factory=dict)
    metadata: dict[str, Any] = Field(default_factory=dict)
    activity_refs: list[str] = Field(default_factory=list)
    first_observed_at: datetime | None = Field(default=None)
    last_observed_at: datetime | None = Field(default=None)
    platform_created_at: datetime | None = Field(default=None)
    collected_at: datetime | None = Field(default=None)
    source_refs: list[str] = Field(default_factory=list)
    observations: list[AttributeObservation] = Field(default_factory=list)
    sources: list[IntelligenceSource] = Field(default_factory=list)
    capabilities_declared: list[AdapterCapability] = Field(default_factory=list)
    platform_data: dict[str, Any] = Field(
        default_factory=dict, description="Platform-specific extension attributes"
    )

    model_config = {"from_attributes": True}

    def get_latest_observation(self, field_name: str) -> AttributeObservation | None:
        """Return the latest observation for a field, preferring higher confidence."""
        candidates = [o for o in self.observations if o.field_name == field_name]
        if not candidates:
            return None
        confidence_order = {"high": 3, "medium": 2, "low": 1, "none": 0}
        candidates.sort(
            key=lambda o: (
                confidence_order.get(o.confidence, 0),
                o.collected_at.isoformat() if o.collected_at else "",
            ),
            reverse=True,
        )
        return candidates[0]

    def get_all_observations(self, field_name: str) -> list[AttributeObservation]:
        """Return all observations for a given field."""
        return [o for o in self.observations if o.field_name == field_name]

    def has_conflicts(self, field_name: str) -> bool:
        """Check whether there are conflicting observations for a field."""
        values: set[str] = set()
        for o in self.observations:
            if o.field_name == field_name:
                values.add(o.value.strip().lower())
        return len(values) > 1
