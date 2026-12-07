"""Unit tests for Signal-to-Noise Scoring & Executive Intelligence Synthesis."""

from __future__ import annotations

from opentrace.api.schemas.common import TargetType
from opentrace.core.profile_enricher import ProfileEnricher
from opentrace.core.signal_synthesis import build_executive_synthesis, score_finding_signal


def test_signal_scoring_separates_critical_high_and_noise() -> None:
    noise_stub = {
        "id": "n1",
        "status": "info",
        "verification_status": "unverified",
        "confidence": "low",
        "title": "No Public InfoStealer Hits (alice)",
        "data": {},
    }
    assert score_finding_signal(noise_stub)["tier"] == "noise"
    assert score_finding_signal(noise_stub)["is_noise"] is True

    not_found = {"id": "n2", "status": "not_found", "title": "Miss"}
    assert score_finding_signal(not_found)["tier"] == "noise"

    rich_hit = {
        "id": "h1",
        "status": "found",
        "verification_status": "verified",
        "confidence": "high",
        "source_name": "GitHub",
        "title": "GitHub Profile",
        "data": {
            "avatar_url": "https://avatars.example/a.png",
            "bio": "Security engineer",
            "created_at": "2016-01-01T00:00:00Z",
            "commit_emails": ["alice@acme.io"],
        },
    }
    scored_hit = score_finding_signal(rich_hit)
    assert scored_hit["tier"] == "high"
    assert scored_hit["score"] >= 80

    crit_hit = {
        "id": "c1",
        "status": "found",
        "verification_status": "verified",
        "confidence": "high",
        "finding_type": "infostealer_breach_metadata",
        "source_name": "InfoStealer & Breach Metadata",
        "title": "InfoStealer / Breach Exposure Detected (2 records)",
        "evidence": "2 stealer records detected",
        "data": {"stealer_count": 2, "breach_count": 0},
    }
    assert score_finding_signal(crit_hit)["tier"] == "critical"


def test_executive_synthesis_and_profile_enricher_integration() -> None:
    findings = [
        {
            "id": "f-noise-1",
            "status": "not_found",
            "source_name": "SiteA",
            "title": "Not Found",
            "data": {},
        },
        {
            "id": "f-noise-2",
            "status": "info",
            "verification_status": "unverified",
            "confidence": "low",
            "source_name": "Phone Dorks",
            "title": "Multi-Format Phone Dorks (4 formats)",
            "data": {},
        },
        {
            "id": "f-crit-1",
            "status": "found",
            "verification_status": "verified",
            "confidence": "high",
            "finding_type": "cloud_secret_exposure",
            "source_name": "Cloud Buckets & Secret Exposure",
            "title": "Cloud / Code Exposure Alerts (1 public buckets)",
            "evidence": "1 public-listable bucket found",
            "data": {"high_or_critical_count": 1, "domain": "acme.io"},
        },
        {
            "id": "f-high-1",
            "status": "found",
            "verification_status": "verified",
            "confidence": "high",
            "source_name": "Immutable User-ID Pivot",
            "title": "Immutable Platform IDs Captured (1 platforms)",
            "evidence": "GitHub ID 583231",
            "data": {
                "immutable_ids": [{"platform": "github", "immutable_id": "583231"}],
                "discovered_emails": ["alice@acme.io"],
            },
        },
    ]

    syn = build_executive_synthesis(
        findings,
        target_query="alice",
        target_type="username",
    )
    assert syn["total_findings"] == 4
    assert syn["actionable_signals"] == 2
    assert syn["noise_suppressed"] == 2
    assert syn["signal_to_noise_pct"] == 50.0
    assert len(syn["risk_alerts"]) == 1
    assert len(syn["top_highlights"]) == 2
    assert "alice@acme.io" in syn["identity_anchors"]["emails"]
    assert "acme.io" in syn["identity_anchors"]["domains"]
    assert "github:583231" in syn["identity_anchors"]["immutable_ids"]

    # Verify ProfileEnricher attaches executive_synthesis automatically
    profile = ProfileEnricher().enrich("alice", TargetType.username, findings)
    assert profile.executive_synthesis is not None
    assert profile.executive_synthesis["actionable_signals"] == 2
