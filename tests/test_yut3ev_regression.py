"""Permanent regression suite for username investigation quality, source accounting, and enrichment."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from opentrace.api.schemas.common import TargetType
from opentrace.api.schemas.investigation import InvestigationRequest
from opentrace.core.deduplication import deduplicate_findings
from opentrace.core.errors import ValidationError
from opentrace.core.html_extractor import is_generic_landing_or_login
from opentrace.core.orchestrator import InvestigationOrchestrator
from opentrace.core.profile_enricher import ProfileEnricher
from opentrace.core.scheduler import BoundedScheduler
from opentrace.core.ssrf import is_safe_target_host_async, validate_safe_url_async
from opentrace.modules.base import ModuleMetadata, OSINTModule
from opentrace.modules.registry import ModuleRegistry, get_default_registry
from opentrace.modules.usernames.github import GitHubUsernameModule
from opentrace.modules.usernames.gitlab import GitLabUsernameModule
from opentrace.modules.usernames.sherlock_community import TrelloUsernameModule


def test_datasets_loaded_in_default_registry() -> None:
    """Verify Maigret, Sherlock, and WhatsMyName adapters are registered."""
    reg = get_default_registry()
    ids = {m.metadata.id for m in reg.list_all()}
    assert any(mid.startswith("username.wmn_") for mid in ids), "WhatsMyName adapters missing"
    assert any(mid.startswith("username.maigret_") for mid in ids), "Maigret adapters missing"
    assert "username.github" in ids
    assert "username.gitlab" in ids
    assert "username.trello" in ids


def test_priority_ordering_puts_native_rich_modules_first() -> None:
    """Ensure high-signal native modules are scheduled before bulk dataset checks."""
    reg = get_default_registry()
    orch = InvestigationOrchestrator(registry=reg)
    selected, _ = orch._select_modules(None, [TargetType.username], profile="standard")
    first_30 = [m.metadata.id for m, _ in selected[:30]]
    assert "username.github" in first_30
    assert "username.gitlab" in first_30
    assert "username.gitleak" in first_30


def test_challenge_and_trello_soft404_detection() -> None:
    """Challenge pages and Trello generic landing pages must be rejected."""
    for title in ("Client Challenge", "Security Verification", "User not found"):
        html = f"<html><head><title>{title}</title></head><body></body></html>"
        is_gen, _ = is_generic_landing_or_login(html, "https://example.com/yut3ev", "yut3ev")
        assert is_gen, f"Expected '{title}' to be flagged as generic/challenge"

    trello = TrelloUsernameModule()
    assert any("Organize anything" in s for s in trello.soft_404_indicators)


@pytest.mark.asyncio
async def test_async_ssrf_blocks_loopback_and_metadata() -> None:
    """Non-blocking async SSRF guard must block loopback and cloud metadata."""
    assert await is_safe_target_host_async("127.0.0.1") is False
    assert await is_safe_target_host_async("169.254.169.254") is False
    assert await is_safe_target_host_async("localhost") is False
    with pytest.raises(ValidationError):
        await validate_safe_url_async("http://169.254.169.254/latest/meta-data/")


@pytest.mark.asyncio
async def test_github_and_gitlab_extract_verified_profile_media_and_created_at() -> None:
    """Deterministic fixture test for yut3ev GitHub and GitLab profile extraction."""
    gh_payload = {
        "id": 187250000,
        "login": "yut3ev",
        "name": "YUTAEV",
        "avatar_url": "https://avatars.githubusercontent.com/u/187250000?v=4",
        "bio": "Security Researcher",
        "company": "OpenTrace",
        "location": "Cairo",
        "blog": "https://yut3ev.dev",
        "followers": 42,
        "following": 10,
        "public_repos": 12,
        "created_at": "2024-11-04T07:28:41Z",
        "type": "User",
    }
    gl_payload = [
        {
            "id": 24000001,
            "username": "yut3ev",
            "name": "yut3ev",
            "avatar_url": "https://gitlab.com/uploads/-/system/user/avatar/24000001/avatar.png",
            "bio": "",
            "location": "",
            "website_url": "https://yut3ev.dev",
            "created_at": "2024-12-01T10:00:00Z",
            "state": "active",
            "web_url": "https://gitlab.com/yut3ev",
        }
    ]

    def _mock_resp(status: int, json_data: object) -> MagicMock:
        resp = MagicMock()
        resp.status_code = status
        resp.json.return_value = json_data
        resp.text = ""
        return resp

    gh_client = MagicMock()
    gh_client.__aenter__ = AsyncMock(return_value=gh_client)
    gh_client.__aexit__ = AsyncMock(return_value=False)
    gh_client.get = AsyncMock(return_value=_mock_resp(200, gh_payload))

    gl_client = MagicMock()
    gl_client.__aenter__ = AsyncMock(return_value=gl_client)
    gl_client.__aexit__ = AsyncMock(return_value=False)
    gl_client.get = AsyncMock(return_value=_mock_resp(200, gl_payload))

    with (
        patch("opentrace.core.ssrf.validate_safe_url", return_value=None),
        patch("opentrace.core.ssrf.create_safe_client", side_effect=[gh_client, gl_client]),
    ):
        gh_findings = await GitHubUsernameModule().run("yut3ev", {})
        gl_findings = await GitLabUsernameModule().run("yut3ev", {})

    assert gh_findings[0]["status"] == "found"
    assert gh_findings[0]["verification_status"] == "verified"
    assert gh_findings[0]["data"]["created_at"] == "2024-11-04T07:28:41Z"
    assert gl_findings[0]["status"] == "found"
    assert gl_findings[0]["verification_status"] == "verified"

    deduped = deduplicate_findings(gh_findings + gl_findings)
    assert len(deduped) == 2

    enricher = ProfileEnricher()
    profile = enricher.enrich("yut3ev", TargetType.username, deduped)
    assert len(profile.accounts) == 2
    assert len(profile.media) == 2
    assert any(
        ev.event_type == "account_created"
        and ev.timestamp_kind.value == "actual_creation"
        and "2024-11-04" in ev.timestamp.isoformat()
        for ev in profile.timeline
    )
    assert len(profile.cross_platform_correlations) >= 1


class _DummySlowModule(OSINTModule):
    metadata = ModuleMetadata(
        id="username.dummy_fast",
        name="Dummy Fast",
        version="1.0.0",
        supported_targets=[TargetType.username],
        source_name="Dummy Fast",
        source_url="https://example.org/{username}",
        description="Dummy fast module for source execution accounting test.",
        timeout=2.0,
    )

    async def run(self, target: str, context: dict | None = None) -> list[dict]:
        await asyncio.sleep(0.01)
        return [
            {
                "module_id": self.metadata.id,
                "source_name": self.metadata.source_name,
                "target_type": "username",
                "status": "not_found",
                "source_status": "no_match",
                "title": "Not found",
                "evidence": "HTTP 404",
                "source_url": f"https://example.org/{target}",
                "observed_at": datetime.now(UTC).isoformat(),
                "confidence": "medium",
                "data": {"status_code": 404},
            }
        ]


@pytest.mark.asyncio
async def test_orchestrator_produces_source_execution_records() -> None:
    """Orchestrator must emit per-source execution records distinct from findings."""
    reg = ModuleRegistry()
    reg.register(_DummySlowModule())
    orch = InvestigationOrchestrator(registry=reg, scheduler=BoundedScheduler(global_concurrency=2))
    req = InvestigationRequest(username="yut3ev", target_type=TargetType.username, query="yut3ev")
    resp = await orch.run_investigation(req)
    assert resp.summary.metrics.registered == 1
    assert resp.summary.metrics.eligible == 1
    assert resp.summary.metrics.attempted == 1
    assert len(resp.source_executions) == 1
    rec = resp.source_executions[0]
    assert rec.source_id == "username.dummy_fast"
    assert rec.lifecycle_status == "succeeded_no_match"
    assert rec.http_status == 404
    assert rec.duration_ms is not None
