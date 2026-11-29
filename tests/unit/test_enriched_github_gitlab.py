"""Unit tests for Enriched GitHub and GitLab Public Profile Modules."""

from __future__ import annotations

import httpx
import pytest
import respx

from opentrace.api.schemas.common import FindingStatus
from opentrace.modules.usernames.github import GitHubUsernameModule
from opentrace.modules.usernames.gitlab import GitLabUsernameModule


@pytest.mark.asyncio
async def test_enriched_github_profile_extraction() -> None:
    """Verify deep profile field extraction from GitHub public API."""
    module = GitHubUsernameModule()
    mock_payload = {
        "login": "octocat",
        "id": 583231,
        "name": "The Octocat",
        "avatar_url": "https://avatars.githubusercontent.com/u/583231?v=4",
        "html_url": "https://github.com/octocat",
        "company": "@github",
        "blog": "https://github.blog",
        "location": "San Francisco",
        "bio": "Building the future of software.",
        "public_repos": 8,
        "public_gists": 8,
        "followers": 15000,
        "following": 9,
        "created_at": "2011-01-25T18:44:36Z",
        "updated_at": "2026-11-20T12:00:00Z",
        "type": "User",
    }

    async with respx.mock(base_url="https://api.github.com") as respx_mock:
        respx_mock.get("/users/octocat").mock(return_value=httpx.Response(200, json=mock_payload))
        findings = await module.run("octocat", context={"investigation_id": "inv_gh"})

    assert len(findings) == 1
    finding = findings[0]
    assert finding["status"] == FindingStatus.found.value
    assert finding["display_name"] == "The Octocat"
    assert finding["username"] == "octocat"
    data = finding["data"]
    assert data["account_id"] == "583231"
    assert data["followers"] == 15000
    assert data["public_repos"] == 8
    assert data["location"] == "San Francisco"
    assert data["created_at"] == "2011-01-25T18:44:36Z"
    from urllib.parse import urlparse

    parsed_avatar = urlparse(data["avatar_url"])
    assert parsed_avatar.scheme == "https"
    assert parsed_avatar.hostname == "avatars.githubusercontent.com"


@pytest.mark.asyncio
async def test_enriched_gitlab_profile_extraction() -> None:
    """Verify deep profile field extraction from GitLab public API."""
    module = GitLabUsernameModule()
    mock_payload = [
        {
            "id": 12345,
            "username": "tanuki",
            "name": "Tanuki Fox",
            "avatar_url": "https://gitlab.com/uploads/-/system/user/avatar/12345/avatar.png",
            "web_url": "https://gitlab.com/tanuki",
            "bio": "GitLab Mascot and Contributor",
            "location": "Global",
            "website_url": "https://about.gitlab.com",
            "work_information": "GitLab Inc.",
            "created_at": "2015-09-01T08:00:00Z",
            "state": "active",
        }
    ]

    async with respx.mock(base_url="https://gitlab.com") as respx_mock:
        respx_mock.get("/api/v4/users?username=tanuki").mock(
            return_value=httpx.Response(200, json=mock_payload)
        )
        findings = await module.run("tanuki", context={"investigation_id": "inv_gl"})

    assert len(findings) == 1
    finding = findings[0]
    assert finding["status"] == FindingStatus.found.value
    assert finding["display_name"] == "Tanuki Fox"
    data = finding["data"]
    assert data["account_id"] == "12345"
    assert data["bio"] == "GitLab Mascot and Contributor"
    assert data["website"] == "https://about.gitlab.com"
    assert data["created_at"] == "2015-09-01T08:00:00Z"
