"""Unit tests for the Username & People Expansion Packs (16 live public-API OSINT modules)."""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from opentrace.api.schemas.common import FindingStatus, TargetType
from opentrace.modules.people.people_expansion_pack import (
    PeopleArabicWikipediaModule,
    PeopleGitHubFullnameModule,
    PeopleHackerNewsMentionsModule,
    PeopleWikidataSocialResolverModule,
    get_people_expansion_modules,
)
from opentrace.modules.registry import get_default_registry
from opentrace.modules.usernames.username_expansion_pack import (
    CodewarsApiUsernameModule,
    MinecraftMojangUsernameModule,
    ModrinthApiUsernameModule,
    WikimediaUserModule,
    get_username_expansion_modules,
)


def _mock_client(
    status_code: int = 200,
    json_payload: Any = None,
    method: str = "get",
) -> MagicMock:
    resp = MagicMock()
    resp.status_code = status_code
    resp.json.return_value = json_payload if json_payload is not None else {}

    client = MagicMock()
    setattr(client, method, AsyncMock(return_value=resp))
    client.__aenter__ = AsyncMock(return_value=client)
    client.__aexit__ = AsyncMock(return_value=False)
    return client


def test_expansion_packs_registered_and_enabled() -> None:
    reg = get_default_registry()
    all_mods = reg.list_all()
    username_mods = reg.list_for_target(TargetType.username)
    name_mods = reg.list_for_target(TargetType.name)

    assert len(all_mods) >= 1288
    assert len(username_mods) >= 1134
    assert len(name_mods) >= 34

    for mod in get_username_expansion_modules():
        found = reg.get(mod.metadata.id)
        assert found is not None
        assert found.metadata.enabled is True
        assert TargetType.username in found.metadata.supported_targets

    for mod in get_people_expansion_modules():
        found = reg.get(mod.metadata.id)
        assert found is not None
        assert found.metadata.enabled is True
        assert TargetType.name in found.metadata.supported_targets


@pytest.mark.asyncio
async def test_codewars_api_found() -> None:
    mod = CodewarsApiUsernameModule()
    payload = {
        "username": "octocat",
        "honor": 1540,
        "clan": "GitHub",
        "ranks": {"overall": {"name": "4 kyu"}},
    }
    with (
        patch(
            "opentrace.modules.usernames.username_expansion_pack.validate_safe_url_async",
            new=AsyncMock(),
        ),
        patch(
            "opentrace.modules.usernames.username_expansion_pack.create_safe_client",
            return_value=_mock_client(200, payload),
        ),
    ):
        findings = await mod.run("octocat", {"investigation_id": "inv-u1"})
    assert len(findings) == 1
    assert findings[0]["status"] == FindingStatus.found.value
    assert "Honor 1540" in findings[0]["title"]
    assert findings[0]["data"]["honor"] == 1540


@pytest.mark.asyncio
async def test_minecraft_mojang_found() -> None:
    mod = MinecraftMojangUsernameModule()
    payload = {"id": "069a79f444e94726a5befca90e38aaf5", "name": "Notch"}
    with (
        patch(
            "opentrace.modules.usernames.username_expansion_pack.validate_safe_url_async",
            new=AsyncMock(),
        ),
        patch(
            "opentrace.modules.usernames.username_expansion_pack.create_safe_client",
            return_value=_mock_client(200, payload),
        ),
    ):
        findings = await mod.run("Notch", {"investigation_id": "inv-u2"})
    assert len(findings) == 1
    assert findings[0]["status"] == FindingStatus.found.value
    assert findings[0]["data"]["account_id"] == "069a79f444e94726a5befca90e38aaf5"


@pytest.mark.asyncio
async def test_modrinth_api_found() -> None:
    mod = ModrinthApiUsernameModule()
    payload = {
        "id": "TEZXhE2U",
        "username": "jellysquid3",
        "role": "developer",
        "bio": "Minecraft performance mods",
        "avatar_url": "https://cdn.modrinth.com/avatar.png",
        "created": "2020-10-15T00:00:00Z",
    }
    with (
        patch(
            "opentrace.modules.usernames.username_expansion_pack.validate_safe_url_async",
            new=AsyncMock(),
        ),
        patch(
            "opentrace.modules.usernames.username_expansion_pack.create_safe_client",
            return_value=_mock_client(200, payload),
        ),
    ):
        findings = await mod.run("jellysquid3", {"investigation_id": "inv-u3"})
    assert len(findings) == 1
    assert findings[0]["status"] == FindingStatus.found.value
    assert findings[0]["data"]["account_id"] == "TEZXhE2U"


@pytest.mark.asyncio
async def test_wikimedia_user_found() -> None:
    mod = WikimediaUserModule()
    payload = {
        "query": {
            "users": [
                {
                    "userid": 24,
                    "name": "Jimbo Wales",
                    "editcount": 20000,
                    "registration": "2001-03-27T00:00:00Z",
                    "groups": ["founder", "user"],
                }
            ]
        }
    }
    with (
        patch(
            "opentrace.modules.usernames.username_expansion_pack.validate_safe_url_async",
            new=AsyncMock(),
        ),
        patch(
            "opentrace.modules.usernames.username_expansion_pack.create_safe_client",
            return_value=_mock_client(200, payload),
        ),
    ):
        findings = await mod.run("Jimbo Wales", {"investigation_id": "inv-u4"})
    assert len(findings) == 1
    assert findings[0]["status"] == FindingStatus.found.value
    assert findings[0]["data"]["edit_count"] == 20000


@pytest.mark.asyncio
async def test_people_github_fullname_found() -> None:
    mod = PeopleGitHubFullnameModule()
    payload = {
        "total_count": 2,
        "items": [
            {
                "login": "torvalds",
                "html_url": "https://github.com/torvalds",
                "avatar_url": "https://avatars.githubusercontent.com/u/1024025?v=4",
            }
        ],
    }
    with (
        patch(
            "opentrace.modules.people.people_expansion_pack.validate_safe_url_async",
            new=AsyncMock(),
        ),
        patch(
            "opentrace.modules.people.people_expansion_pack.create_safe_client",
            return_value=_mock_client(200, payload),
        ),
    ):
        findings = await mod.run("Linus Torvalds", {"investigation_id": "inv-p1"})
    assert len(findings) == 1
    assert findings[0]["status"] == FindingStatus.found.value
    assert findings[0]["data"]["handles"] == ["torvalds"]


@pytest.mark.asyncio
async def test_people_arabic_wikipedia_found() -> None:
    mod = PeopleArabicWikipediaModule()
    payload = {
        "query": {
            "search": [
                {
                    "title": "محمد صلاح",
                    "snippet": "<span>محمد صلاح</span> لاعب كرة قدم مصري",
                }
            ]
        }
    }
    with (
        patch(
            "opentrace.modules.people.people_expansion_pack.validate_safe_url_async",
            new=AsyncMock(),
        ),
        patch(
            "opentrace.modules.people.people_expansion_pack.create_safe_client",
            return_value=_mock_client(200, payload),
        ),
    ):
        findings = await mod.run("محمد صلاح", {"investigation_id": "inv-p2"})
    assert len(findings) == 1
    assert findings[0]["status"] == FindingStatus.found.value
    assert "ar.wikipedia.org" in findings[0]["profile_url"]


@pytest.mark.asyncio
async def test_people_hackernews_mentions_found() -> None:
    mod = PeopleHackerNewsMentionsModule()
    payload = {
        "nbHits": 14,
        "hits": [
            {
                "title": "Linus Torvalds on Linux 6.12",
                "objectID": "123456",
            }
        ],
    }
    with (
        patch(
            "opentrace.modules.people.people_expansion_pack.validate_safe_url_async",
            new=AsyncMock(),
        ),
        patch(
            "opentrace.modules.people.people_expansion_pack.create_safe_client",
            return_value=_mock_client(200, payload),
        ),
    ):
        findings = await mod.run("Linus Torvalds", {"investigation_id": "inv-p3"})
    assert len(findings) == 1
    assert findings[0]["status"] == FindingStatus.found.value
    assert findings[0]["data"]["total_hits"] == 14


@pytest.mark.asyncio
async def test_people_wikidata_social_resolver_found() -> None:
    mod = PeopleWikidataSocialResolverModule()
    r1 = MagicMock()
    r1.status_code = 200
    r1.json.return_value = {"search": [{"id": "Q34253"}]}

    r2 = MagicMock()
    r2.status_code = 200
    r2.json.return_value = {
        "entities": {
            "Q34253": {
                "claims": {
                    "P2037": [{"mainsnak": {"datavalue": {"value": "torvalds"}}}],
                    "P18": [{"mainsnak": {"datavalue": {"value": "Linus_Torvalds.jpg"}}}],
                }
            }
        }
    }

    client = MagicMock()
    client.get = AsyncMock(side_effect=[r1, r2])
    client.__aenter__ = AsyncMock(return_value=client)
    client.__aexit__ = AsyncMock(return_value=False)

    with (
        patch(
            "opentrace.modules.people.people_expansion_pack.validate_safe_url_async",
            new=AsyncMock(),
        ),
        patch(
            "opentrace.modules.people.people_expansion_pack.create_safe_client",
            return_value=client,
        ),
    ):
        findings = await mod.run("Linus Torvalds", {"investigation_id": "inv-p4"})
    assert len(findings) == 1
    assert findings[0]["status"] == FindingStatus.found.value
    assert findings[0]["data"]["social_handles"]["github"] == "torvalds"
    assert "Linus_Torvalds.jpg" in findings[0]["data"]["avatar_url"]
