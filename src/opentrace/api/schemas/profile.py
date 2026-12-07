"""Unified Intelligence Profile schema for enriched OSINT representations."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, Field

from opentrace.api.schemas.common import (
    AttributeStatus,
    AttributeVisibility,
    ExtractionMethod,
    TargetType,
    TimestampKind,
)


class ProfileAttributeSchema(BaseModel):
    """Normalized, evidence-backed individual profile attribute."""

    field_name: str = Field(..., description="Name of the attribute (e.g. bio, location, email)")
    value: Any = Field(..., description="Observed or normalized value")
    source_platform: str = Field(..., description="Source platform name")
    source_url: str | None = Field(default=None, description="Exact source reference URL")
    collection_timestamp: datetime = Field(
        default_factory=lambda: datetime.now(UTC),
        description="UTC timestamp when data was fetched",
    )
    source_timestamp: datetime | None = Field(
        default=None, description="Original timestamp on the platform if available"
    )
    extraction_method: ExtractionMethod | str = Field(
        default=ExtractionMethod.html_metadata,
        description="Collection method used to extract attribute",
    )
    confidence_score: float = Field(
        default=0.8, ge=0.0, le=1.0, description="Confidence in accuracy of this attribute"
    )
    verification_status: AttributeStatus | str = Field(
        default=AttributeStatus.observed, description="Verification status"
    )
    visibility_classification: AttributeVisibility | str = Field(
        default=AttributeVisibility.public, description="Visibility classification"
    )
    evidence_reference: str | None = Field(
        default=None, description="Evidence hash or finding reference ID"
    )


class AccountMetadataSchema(BaseModel):
    """Detailed profile and account metadata for a specific platform."""

    platform: str = Field(..., description="Platform identifier or name")
    account_id: str | None = Field(default=None, description="Platform internal account ID")
    username: str | None = Field(default=None, description="Username or handle")
    display_name: str | None = Field(default=None, description="Display or real name")
    profile_url: str | None = Field(default=None, description="Canonical public URL")
    avatar_url: str | None = Field(default=None, description="Avatar image URL")
    bio: str | None = Field(default=None, description="Bio or description")
    location: str | None = Field(default=None, description="Declared location")
    website: str | None = Field(default=None, description="Public website or link")
    account_type: str = Field(
        default="individual", description="individual, organization, bot, unknown"
    )
    followers_count: int | None = Field(default=None, description="Follower count")
    following_count: int | None = Field(default=None, description="Following count")
    public_repos_count: int | None = Field(default=None, description="Repositories or projects")
    language: str | None = Field(default=None, description="Observed profile or page language")
    country: str | None = Field(default=None, description="Observed profile country")
    bio_links: list[str] = Field(
        default_factory=list,
        description="Outbound profile or bio links extracted from page metadata",
    )
    created_at: datetime | None = Field(
        default=None, description="Platform-exposed account creation date"
    )
    updated_at: datetime | None = Field(default=None, description="Platform-exposed last update")
    first_observed_at: datetime = Field(
        default_factory=lambda: datetime.now(UTC), description="First observation by OpenTrace"
    )
    verification_state: str = Field(
        default="verified",
        description="Account identity verification state (verified, candidate, unverified)",
    )
    developer_activity: dict[str, Any] | None = Field(
        default=None,
        description="Developer activity metrics, commit history, heatmap, and timezone data",
    )
    public_emails: list[dict[str, Any]] = Field(
        default_factory=list,
        description="Public emails discovered from profile or commit history with provenance and classification",
    )
    cryptographic_keys: list[dict[str, Any]] = Field(
        default_factory=list,
        description="Public GPG and SSH keys metadata associated with the developer profile",
    )
    repository_intel: dict[str, Any] | None = Field(
        default=None,
        description="Repository and commit intelligence summary",
    )


class PublicActivityEvent(BaseModel):
    """A chronologically positioned public activity or registration event."""

    event_id: str = Field(..., description="Unique event ID")
    platform: str = Field(..., description="Source platform name")
    event_type: str = Field(
        ..., description="account_created, profile_updated, post_activity, cert_logged"
    )
    timestamp: datetime = Field(..., description="Event timestamp")
    timestamp_kind: TimestampKind | str = Field(
        default=TimestampKind.actual_creation,
        description="Kind of timestamp (actual_creation, source_timestamp, first_observed, data_collected)",
    )
    description: str = Field(..., description="Human-readable event summary")
    source_url: str | None = Field(default=None, description="Source URL reference")
    evidence_hash: str | None = Field(default=None, description="Cryptographic evidence hash")


class ProfileMediaItem(BaseModel):
    """A public profile image, banner, or media reference with cryptographic tracking."""

    media_id: str = Field(..., description="Unique media ID")
    platform: str = Field(..., description="Platform name")
    media_type: str = Field(default="avatar", description="avatar, banner, icon")
    url: str = Field(..., description="Direct public media URL")
    content_hash: str | None = Field(default=None, description="SHA-256 hash if computed")
    observed_at: datetime = Field(
        default_factory=lambda: datetime.now(UTC), description="Observation timestamp"
    )


class UnifiedIntelligenceProfile(BaseModel):
    """Consolidated, multi-source intelligence profile for an investigation target."""

    target_query: str = Field(..., description="Investigation root target")
    target_type: TargetType = Field(..., description="Target modality")
    primary_display_name: str | None = Field(default=None, description="Primary resolved name")
    canonical_avatar_url: str | None = Field(default=None, description="Primary avatar URL")
    biographies: list[ProfileAttributeSchema] = Field(default_factory=list)
    locations: list[ProfileAttributeSchema] = Field(default_factory=list)
    websites_and_social: list[ProfileAttributeSchema] = Field(default_factory=list)
    languages: list[ProfileAttributeSchema] = Field(default_factory=list)
    countries: list[ProfileAttributeSchema] = Field(default_factory=list)
    external_user_ids: list[ProfileAttributeSchema] = Field(default_factory=list)
    professional_affiliations: list[ProfileAttributeSchema] = Field(default_factory=list)
    account_statistics: dict[str, Any] = Field(default_factory=dict)
    accounts: list[AccountMetadataSchema] = Field(default_factory=list)
    timeline: list[PublicActivityEvent] = Field(default_factory=list)
    media: list[ProfileMediaItem] = Field(default_factory=list)
    geo_points: list[dict[str, Any]] = Field(default_factory=list)
    cross_platform_correlations: list[dict[str, Any]] = Field(default_factory=list)
    behavioral_analytics: dict[str, Any] | None = Field(
        default=None,
        description="24x7 UTC activity heatmap, sleep-trough timezone estimation, and temporal correlation",
    )
    stylometry_analysis: dict[str, Any] | None = Field(
        default=None,
        description="Linguistic stylometry fingerprints and cross-platform similarity comparisons",
    )
    visual_osint: dict[str, Any] | None = Field(
        default=None,
        description="Discovered profile avatars, reverse-image search links, and visual OSINT metadata",
    )
    handle_age_analysis: dict[str, Any] | None = Field(
        default=None,
        description="Cross-platform handle creation timeline and potential handle-squatting alerts",
    )
    person_clusters: dict[str, Any] | None = Field(
        default=None,
        description="Name disambiguation clusters grouping multi-source findings into distinct candidate persons",
    )
    pivot_trace: dict[str, Any] | None = Field(
        default=None,
        description="Multi-hop recursive auto-pivot chain showing Hop 1 -> Hop 2 -> Hop 3 discoveries",
    )
    executive_synthesis: dict[str, Any] | None = Field(
        default=None,
        description="Signal-to-noise scoring, top golden highlights, risk alerts, and verified identity anchors",
    )
    opsec_assessment: dict[str, Any] | None = Field(
        default=None,
        description="Defensive OPSEC exposure score (0-100), grade (A-F), and prioritized P0-P3 remediation playbook",
    )
    missing_or_restricted_fields: list[str] = Field(default_factory=list)
