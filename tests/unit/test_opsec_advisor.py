"""Unit tests for the Defensive OPSEC & Exposure Remediation Engine."""

from __future__ import annotations

from opentrace.api.schemas.common import TargetType
from opentrace.core.opsec_advisor import build_opsec_assessment
from opentrace.core.profile_enricher import ProfileEnricher


def test_opsec_assessment_clean_profile_gets_grade_a() -> None:
    res = build_opsec_assessment([], target_query="ghost", target_type="username")
    assert res["exposure_score"] == 0
    assert res["opsec_grade"] == "A"
    assert res["risk_level"] == "low"
    assert res["remediation_plan"] == []


def test_opsec_assessment_prioritizes_p0_through_p3_and_integrates_with_enricher() -> None:
    findings = [
        {
            "id": "f1",
            "module_id": "security.infostealer_intel",
            "finding_type": "infostealer_breach_metadata",
            "status": "found",
            "data": {"stealer_count": 1, "breach_count": 2},
        },
        {
            "id": "f2",
            "module_id": "security.cloud_secret_scanner",
            "finding_type": "cloud_secret_exposure",
            "status": "found",
            "data": {"public_listable_buckets": 1, "code_exposures": [{"path": ".env"}]},
        },
        {
            "id": "f3",
            "module_id": "username.github",
            "status": "found",
            "data": {"commit_emails": ["alice@corp.io"], "avatar_url": "https://ex/1.png"},
        },
        {
            "id": "f4",
            "module_id": "web.document_metadata_crawler",
            "finding_type": "domain_document_metadata",
            "status": "found",
            "data": {"authors": ["Alice"], "system_usernames": ["alice_win"]},
        },
        {
            "id": "f5",
            "module_id": "username.immutable_id_pivot",
            "finding_type": "immutable_user_ids",
            "status": "found",
            "data": {"immutable_id_count": 3, "avatar_url": "https://ex/2.png"},
        },
    ]

    res = build_opsec_assessment(
        findings,
        target_query="alice",
        target_type="username",
        visual_osint={"avatar_count": 2},
        stylometry_analysis={"pairwise_comparisons": [{"composite_similarity": 0.72}]},
        behavioral_analytics={
            "has_sufficient_data": True,
            "timezone_estimation": {"utc_offset_label": "UTC+2"},
        },
    )
    assert res["opsec_grade"] == "F"
    assert res["exposure_score"] >= 80
    assert res["exposures_detected"] >= 6

    # Ensure strictly ordered P0 -> P1 -> P2 -> P3 with sequential step numbering
    priorities = [item["priority"] for item in res["remediation_plan"]]
    rank = {"P0": 0, "P1": 1, "P2": 2, "P3": 3}
    assert [rank[p] for p in priorities] == sorted(rank[p] for p in priorities)
    assert [item["step"] for item in res["remediation_plan"]] == list(
        range(1, len(res["remediation_plan"]) + 1)
    )
    assert priorities[0] == "P0"

    # ProfileEnricher attaches opsec_assessment automatically
    profile = ProfileEnricher().enrich("alice", TargetType.username, findings)
    assert profile.opsec_assessment is not None
    assert profile.opsec_assessment["exposures_detected"] >= 5
