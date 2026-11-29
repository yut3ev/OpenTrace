"""Unit tests for Scheduled Monitoring and Target Diff Engine."""

from __future__ import annotations

import httpx
import pytest
import respx

from opentrace.api.schemas.common import FindingStatus, TargetType
from opentrace.core.monitoring import ScheduledMonitoringEngine


def test_monitoring_target_registration() -> None:
    """Verify target registration and snapshot baseline."""
    engine = ScheduledMonitoringEngine()
    target = engine.register_target("suspect_alpha", TargetType.username, interval_seconds=3600)

    assert target.target_query == "suspect_alpha"
    assert target.interval_seconds == 3600
    assert engine.get_target(target.target_id) is not None


def test_compare_snapshots_diff_detection() -> None:
    """Verify detection of newly discovered accounts across sweeps."""
    engine = ScheduledMonitoringEngine()
    target = engine.register_target("target_beta", TargetType.username)

    baseline_findings = [
        {
            "source_name": "GitHub",
            "matched_identifier": "target_beta",
            "status": FindingStatus.found.value,
        }
    ]

    # First run establishes baseline
    res1 = engine.compare_snapshots(target, baseline_findings)
    assert res1["total_active_profiles"] == 1
    assert "GitHub" in res1["added_sources"]

    # Second run with an additional account discovered (GitLab)
    second_findings = [
        {
            "source_name": "GitHub",
            "matched_identifier": "target_beta",
            "status": FindingStatus.found.value,
        },
        {
            "source_name": "GitLab",
            "matched_identifier": "target_beta",
            "status": FindingStatus.found.value,
        },
    ]

    res2 = engine.compare_snapshots(target, second_findings)
    assert res2["has_changed"] is True
    assert res2["added_sources_count"] == 1
    assert "GitLab" in res2["added_sources"]
    assert res2["removed_sources_count"] == 0


@pytest.mark.asyncio
async def test_dispatch_webhook_alert() -> None:
    """Verify secure delivery of diff notification."""
    engine = ScheduledMonitoringEngine()
    webhook_url = "https://webhook.example.com/alerts"
    diff_report = {"target_query": "target_gamma", "added_sources": ["Telegram"]}

    async with respx.mock(base_url="https://webhook.example.com") as respx_mock:
        respx_mock.post("/alerts").mock(return_value=httpx.Response(200, json={"status": "ok"}))
        success = await engine.dispatch_webhook_alert(webhook_url, diff_report)

    assert success is True


def test_source_budget_and_deduplication() -> None:
    """Verify source rate budget limits and alert deduplication."""
    engine = ScheduledMonitoringEngine()
    budget = engine.set_source_budget("twitter", max_requests=2, window_seconds=3600)

    assert budget.can_consume() is True
    assert budget.consume() is True
    assert budget.consume() is True
    # Quota exhausted
    assert budget.can_consume() is False
    assert budget.consume() is False
    assert budget.remaining_quota() == 0

    # Test deduplication across sweeps
    target = engine.register_target("actor_x", TargetType.username)
    f1 = {
        "id": "hash-1",
        "source_name": "Steam",
        "status": "found",
        "matched_identifier": "actor_x",
    }

    # Sweep 1
    res1 = engine.compare_snapshots(target, [f1])
    assert res1["unseen_new_findings_count"] == 1

    # Sweep 2 with same finding: should be deduplicated (unseen count == 0)
    res2 = engine.compare_snapshots(target, [f1])
    assert res2["unseen_new_findings_count"] == 0
