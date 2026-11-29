"""Integration tests verifying end-to-end Deep Profile Enrichment in investigations."""

from __future__ import annotations

import pytest
import respx
from httpx import Response

from opentrace.api.schemas.investigation import InvestigationRequest
from opentrace.core.orchestrator import InvestigationOrchestrator
from opentrace.modules.registry import ModuleRegistry
from opentrace.modules.usernames.github import GitHubUsernameModule
from opentrace.modules.usernames.gitlab import GitLabUsernameModule
from opentrace.storage.memory import MemoryStorage


@pytest.mark.asyncio
@respx.mock
async def test_end_to_end_enriched_investigation() -> None:
    """Verify that an investigation produces a fully populated UnifiedIntelligenceProfile."""
    registry = ModuleRegistry()
    registry.register(GitHubUsernameModule())
    registry.register(GitLabUsernameModule())

    storage = MemoryStorage()
    orchestrator = InvestigationOrchestrator(registry=registry, storage=storage)

    # Mock GitHub API
    respx.get("https://api.github.com/users/octocat").mock(
        return_value=Response(
            200,
            json={
                "login": "octocat",
                "id": 583231,
                "name": "The Octocat",
                "bio": "GitHub's official mascot and open-source enthusiast.",
                "avatar_url": "https://avatars.githubusercontent.com/u/583231?v=4",
                "company": "@github",
                "blog": "https://github.blog",
                "location": "San Francisco, CA",
                "public_repos": 8,
                "followers": 9500,
                "following": 9,
                "created_at": "2011-01-25T18:44:36Z",
                "updated_at": "2026-03-01T10:00:00Z",
                "html_url": "https://github.com/octocat",
            },
        )
    )

    # Mock GitLab API
    respx.get("https://gitlab.com/api/v4/users?username=octocat").mock(
        return_value=Response(
            200,
            json=[
                {
                    "id": 12345,
                    "username": "octocat",
                    "name": "Mona Lisa Octocat",
                    "avatar_url": "https://gitlab.com/uploads/-/system/user/avatar/12345/avatar.png",
                    "web_url": "https://gitlab.com/octocat",
                    "state": "active",
                }
            ],
        )
    )

    req = InvestigationRequest(
        username="octocat",
        max_concurrency=4,
    )

    result = await orchestrator.run_investigation(req)

    assert result.request["username"] == "octocat"
    assert len(result.findings) >= 2

    # Verify Unified Profile was synthesized
    profile = result.unified_profile
    assert profile is not None
    assert profile.target_query == "octocat"
    assert profile.primary_display_name is not None

    # Verify Accounts Matrix
    platforms = {acc.platform for acc in profile.accounts}
    assert "GitHub" in platforms
    assert "GitLab" in platforms

    # Verify Biographies and Locations
    assert len(profile.biographies) >= 1
    assert "GitHub's official mascot" in profile.biographies[0].value

    assert len(profile.locations) >= 1
    assert "San Francisco" in profile.locations[0].value

    # Verify Media Gallery
    assert len(profile.media) >= 1
    avatar_urls = [m.url for m in profile.media]
    assert any("githubusercontent" in u for u in avatar_urls)

    # Verify Timeline Activity
    assert len(profile.timeline) >= 1
    events = [e.event_type for e in profile.timeline]
    assert "account_created" in events
