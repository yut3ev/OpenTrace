"""Unit tests for Unified Profile Schemas and Capabilities."""

from __future__ import annotations

from datetime import UTC, datetime

from opentrace.api.schemas.common import AttributeStatus, AttributeVisibility, TargetType, TimestampKind
from opentrace.api.schemas.profile import (
    AccountMetadataSchema,
    ProfileAttributeSchema,
    ProfileMediaItem,
    PublicActivityEvent,
    UnifiedIntelligenceProfile,
)
from opentrace.core.capabilities import OperationalState, get_adapter_capability


def test_unified_profile_schema_construction() -> None:
    """Verify construction and validation of UnifiedIntelligenceProfile."""
    profile = UnifiedIntelligenceProfile(
        target_query="investigator_zero",
        target_type=TargetType.username,
        primary_display_name="Investigator Zero",
        canonical_avatar_url="https://avatars.example.com/iz.png",
        biographies=[
            ProfileAttributeSchema(
                field_name="bio",
                value="Independent intelligence researcher.",
                source_platform="GitHub",
                source_url="https://github.com/investigator_zero",
            )
        ],
        locations=[
            ProfileAttributeSchema(
                field_name="location",
                value="Oslo, Norway",
                source_platform="GitLab",
                source_url="https://gitlab.com/investigator_zero",
            )
        ],
        accounts=[
            AccountMetadataSchema(
                platform="GitHub",
                username="investigator_zero",
                display_name="Investigator Zero",
                avatar_url="https://avatars.example.com/iz.png",
                public_repos_count=14,
                followers_count=120,
            )
        ],
        timeline=[
            PublicActivityEvent(
                event_id="ev_001",
                platform="GitHub",
                event_type="account_created",
                timestamp=datetime(2021, 5, 12, tzinfo=UTC),
                timestamp_kind=TimestampKind.actual_creation,
                description="GitHub account created.",
            )
        ],
        media=[
            ProfileMediaItem(
                media_id="med_001",
                platform="GitHub",
                media_type="avatar",
                url="https://avatars.example.com/iz.png",
                content_hash="sha256:7f8a...",
            )
        ],
    )

    dumped = profile.model_dump()
    assert dumped["target_query"] == "investigator_zero"
    assert len(dumped["accounts"]) == 1
    assert dumped["accounts"][0]["followers_count"] == 120
    assert dumped["timeline"][0]["timestamp_kind"] == "actual_creation"
    assert dumped["locations"][0]["value"] == "Oslo, Norway"


def test_adapter_capability_lookup() -> None:
    """Verify capability lookup and state reporting."""
    gh_cap = get_adapter_capability("username.github")
    assert gh_cap.platform_name == "GitHub"
    assert gh_cap.official_api is True
    assert "public_repos" in gh_cap.supported_fields
    assert gh_cap.state == OperationalState.operational
