"""Unit tests for Immutable User-ID Pivot (GitHub, GitLab, Reddit, Bluesky DID, Mastodon, Steam, Telegram)."""

from __future__ import annotations

import httpx
import pytest
from fastapi.testclient import TestClient

from opentrace.api.app import app
from opentrace.core.correlation import build_edges, extract_entities
from opentrace.modules.registry import get_default_registry
from opentrace.modules.usernames.immutable_id_pivot import (
    UsernameImmutableIdModule,
    resolve_immutable_user_id,
)


@pytest.mark.asyncio
async def test_immutable_id_forward_extraction_and_graph(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def _noop(_u: str) -> None:
        return None

    monkeypatch.setattr(
        "opentrace.modules.usernames.immutable_id_pivot.validate_safe_url_async", _noop
    )
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", "bot-test-token")

    def _handler(req: httpx.Request) -> httpx.Response:
        u = str(req.url)
        if "api.github.com/users/octocat" in u:
            return httpx.Response(
                200,
                json={"id": 583231, "login": "octocat", "html_url": "https://github.com/octocat"},
            )
        if "gitlab.com/api/v4/users" in u:
            return httpx.Response(
                200,
                json=[{"id": 9901, "username": "octocat", "web_url": "https://gitlab.com/octocat"}],
            )
        if "reddit.com/user/octocat/about.json" in u:
            return httpx.Response(200, json={"data": {"id": "6l4z3", "name": "octocat"}})
        if "public.api.bsky.app" in u:
            return httpx.Response(
                200, json={"did": "did:plc:abc123xyz", "handle": "octocat.bsky.social"}
            )
        if "mastodon.social/api/v1/accounts/lookup" in u:
            return httpx.Response(
                200,
                json={
                    "id": "1092500",
                    "acct": "octocat",
                    "url": "https://mastodon.social/@octocat",
                },
            )
        if "steamcommunity.com/id/octocat" in u:
            return httpx.Response(
                200, text="<profile><steamID64>76561198000000001</steamID64></profile>"
            )
        if "api.telegram.org/bot" in u:
            return httpx.Response(
                200, json={"ok": True, "result": {"id": -100123456789, "username": "octocat"}}
            )
        return httpx.Response(404)

    mod = UsernameImmutableIdModule()
    findings = await mod.run("octocat", {"immutable_id_transport": httpx.MockTransport(_handler)})
    assert len(findings) == 1
    f = findings[0]
    assert f["status"] == "found"
    assert f["data"]["immutable_id_count"] == 7
    plats = {r["platform"] for r in f["data"]["immutable_ids"]}
    assert plats == {"github", "gitlab", "reddit", "bluesky", "mastodon", "steam", "telegram"}

    entities = extract_entities(findings)
    edges = build_edges(entities, findings)
    assert any(e.type == "external_id" and e.value == "bluesky:did:plc:abc123xyz" for e in entities)
    assert sum(1 for e in edges if e.relation == "has_immutable_id") == 7


@pytest.mark.asyncio
async def test_immutable_id_reverse_resolution_detects_rename(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def _noop(_u: str) -> None:
        return None

    monkeypatch.setattr(
        "opentrace.modules.usernames.immutable_id_pivot.validate_safe_url_async", _noop
    )

    def _handler(req: httpx.Request) -> httpx.Response:
        u = str(req.url)
        if "api.github.com/user/583231" in u:
            return httpx.Response(
                200,
                json={
                    "id": 583231,
                    "login": "octocat_renamed",
                    "html_url": "https://github.com/octocat_renamed",
                },
            )
        if "public.api.bsky.app" in u and "did%3Aplc%3Aabc123xyz" in u:
            return httpx.Response(
                200,
                json={
                    "did": "did:plc:abc123xyz",
                    "handle": "newname.bsky.social",
                    "displayName": "New Name",
                },
            )
        if "steamcommunity.com/profiles/76561198000000001" in u:
            return httpx.Response(
                200,
                text="<profile><steamID64>76561198000000001</steamID64><customURL><![CDATA[new_steam_handle]]></customURL><steamID><![CDATA[Gamer]]></steamID></profile>",
            )
        return httpx.Response(404)

    transport = httpx.MockTransport(_handler)
    gh = await resolve_immutable_user_id(
        "github", "583231", previous_handle="octocat", transport=transport
    )
    assert gh["status"] == "resolved"
    assert gh["current_handle"] == "octocat_renamed"
    assert gh["handle_changed"] is True

    bs = await resolve_immutable_user_id(
        "bluesky", "did:plc:abc123xyz", previous_handle="octocat", transport=transport
    )
    assert bs["status"] == "resolved"
    assert bs["current_handle"] == "newname.bsky.social"
    assert bs["handle_changed"] is True

    st = await resolve_immutable_user_id(
        "steam", "76561198000000001", previous_handle="old_handle", transport=transport
    )
    assert st["status"] == "resolved"
    assert st["current_handle"] == "new_steam_handle"
    assert st["handle_changed"] is True


def test_immutable_id_registry_and_api(monkeypatch: pytest.MonkeyPatch) -> None:
    assert get_default_registry().get("username.immutable_id_pivot") is not None

    async def _fake_resolve(
        platform: str, user_id: str, *, previous_handle: str | None = None
    ) -> dict[str, object]:
        return {
            "status": "resolved",
            "platform": platform,
            "immutable_id": user_id,
            "current_handle": "renamed_dev",
            "previous_handle": previous_handle,
            "handle_changed": True,
            "profile_url": "https://github.com/renamed_dev",
        }

    monkeypatch.setattr("opentrace.api.routes.analytics.resolve_immutable_user_id", _fake_resolve)
    client = TestClient(app)
    resp = client.post(
        "/api/v1/analytics/immutable-id-resolve",
        json={"platform": "github", "user_id": "583231", "previous_handle": "old_dev"},
    )
    assert resp.status_code == 200
    assert resp.json()["handle_changed"] is True
