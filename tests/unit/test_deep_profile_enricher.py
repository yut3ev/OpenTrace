"""Unit tests for ProfileEnricher engine."""

from __future__ import annotations

from datetime import UTC, datetime

from opentrace.api.schemas.common import FindingStatus, TargetType, TimestampKind
from opentrace.core.profile_enricher import ProfileEnricher


def test_profile_enricher_aggregation() -> None:
    """Verify that multi-source findings aggregate into accounts, timeline, and media."""
    enricher = ProfileEnricher()

    sample_findings = [
        {
            "id": "f_gh",
            "source_name": "GitHub",
            "status": FindingStatus.found.value,
            "observed_at": datetime(2026, 11, 29, 12, 0, tzinfo=UTC),
            "evidence_hash": "sha256:aaa111",
            "data": {
                "username": "janedoe",
                "display_name": "Jane Doe",
                "bio": "Lead Security Architect",
                "avatar_url": "https://avatars.example.com/jane.jpg",
                "location": "Berlin, Germany",
                "website": "https://janedoe.io",
                "followers": 350,
                "public_repos": 42,
                "created_at": "2019-03-15T10:00:00Z",
            },
        },
        {
            "id": "f_gl",
            "source_name": "GitLab",
            "status": FindingStatus.found.value,
            "observed_at": datetime(2026, 11, 29, 12, 1, tzinfo=UTC),
            "evidence_hash": "sha256:bbb222",
            "data": {
                "username": "janedoe",
                "display_name": "Jane Doe",
                "avatar_url": "https://gitlab.example.com/jane_avatar.png",
                "location": "Berlin, Germany",
                "created_at": "2020-07-20T14:30:00Z",
            },
        },
    ]

    profile = enricher.enrich("janedoe", TargetType.username, sample_findings)

    assert profile.primary_display_name == "Jane Doe"
    assert profile.canonical_avatar_url == "https://avatars.example.com/jane.jpg"
    assert len(profile.accounts) == 2
    assert len(profile.media) == 2
    assert len(profile.biographies) >= 1
    assert profile.biographies[0].value == "Lead Security Architect"
    assert len(profile.locations) >= 1

    # Verify timeline only includes real historical events (no synthetic scan-time observation noise)
    assert len(profile.timeline) == 2  # 2 real creation events
    creation_events = [
        e for e in profile.timeline if e.timestamp_kind == TimestampKind.actual_creation
    ]
    assert len(creation_events) == 2
    assert creation_events[0].platform == "GitHub"
    assert creation_events[1].platform == "GitLab"
