"""Unit tests for the Email Deep Intel Pack (Avatars, Activity Hours, Gmail/Yahoo/Yandex/Microsoft support)."""

from __future__ import annotations

import httpx
import pytest
import respx

from opentrace.api.schemas.common import TargetType
from opentrace.modules.email.email_deep_intel_pack import (
    EmailActivityTimelineModule,
    EmailAvatarWaterfallModule,
    EmailGitHubUserProfileModule,
    EmailGoogleCalendarPublicModule,
    EmailUniversalProviderProfilerModule,
    classify_email_provider,
    get_email_deep_intel_modules,
)
from opentrace.modules.registry import get_default_registry


def test_email_deep_pack_registered_and_provider_variants() -> None:
    pack = get_email_deep_intel_modules()
    assert len(pack) == 8

    reg = get_default_registry()
    email_mods = [m for m in reg.list_all() if TargetType.email in m.metadata.supported_targets]
    assert len(email_mods) >= 44

    # Gmail dot-insensitivity & +tag
    gm = classify_email_provider("a.l.i.c.e+work@googlemail.com")
    assert gm["family"] == "google"
    assert gm["canonical_email"] == "alice@gmail.com"
    assert gm["clean_handle"] == "alice"

    # Yahoo / YMail / Rocketmail
    yh = classify_email_provider("omar_dev@ymail.com")
    assert yh["family"] == "yahoo"
    assert "omar_dev@yahoo.com" in yh["sibling_addresses"]

    # Yandex / ya.ru
    yx = classify_email_provider("ivan@ya.ru")
    assert yx["family"] == "yandex"
    assert "ivan@yandex.ru" in yx["sibling_addresses"]
    assert "ivan@yandex.com" in yx["sibling_addresses"]

    # Microsoft Outlook / Hotmail / Live
    ms = classify_email_provider("sara@hotmail.com")
    assert ms["family"] == "microsoft"
    assert "sara@outlook.com" in ms["sibling_addresses"]


@pytest.mark.asyncio
async def test_universal_provider_module_runs() -> None:
    res = await EmailUniversalProviderProfilerModule().run("user@ya.ru")
    assert len(res) == 1
    assert res[0]["status"] == "info"
    assert res[0]["data"]["family"] == "yandex"


@pytest.mark.asyncio
@respx.mock
async def test_avatar_waterfall_activity_and_calendar(monkeypatch: pytest.MonkeyPatch) -> None:
    async def _noop(_url: str) -> None:
        return None

    monkeypatch.setattr(
        "opentrace.modules.email.email_deep_intel_pack.validate_safe_url_async", _noop
    )

    # Avatar Waterfall: Gravatar 200 + others 404
    respx.head(url__regex=r"https://www\.gravatar\.com/avatar/.*").mock(
        return_value=httpx.Response(200, headers={"content-type": "image/jpeg"})
    )
    respx.head(url__regex=r"https://seccdn\.libravatar\.org/avatar/.*").mock(
        return_value=httpx.Response(404)
    )
    respx.head(url__regex=r"https://unavatar\.io/.*").mock(return_value=httpx.Response(404))
    respx.get(url__regex=r"https://api\.github\.com/search/users.*").mock(
        return_value=httpx.Response(
            200,
            json={
                "items": [
                    {"login": "alice", "avatar_url": "https://avatars.githubusercontent.com/u/1"}
                ]
            },
        )
    )
    av_res = await EmailAvatarWaterfallModule().run("alice@gmail.com")
    assert av_res[0]["status"] == "found"
    assert av_res[0]["data"]["avatar_url"]
    assert len(av_res[0]["data"]["avatars"]) == 2
    assert "google_lens" in av_res[0]["data"]["reverse_image_links"]

    # Activity Timeline: GitHub commits + HN timestamps
    respx.get(url__regex=r"https://api\.github\.com/search/commits.*").mock(
        return_value=httpx.Response(
            200,
            json={
                "items": [
                    {"commit": {"author": {"date": "2026-10-05T14:30:00+02:00"}}},
                    {"commit": {"author": {"date": "2026-10-06T15:10:00+02:00"}}},
                ]
            },
        )
    )
    respx.get(url__regex=r"https://hn\.algolia\.com/api/v1/search_by_date.*").mock(
        return_value=httpx.Response(
            200, json={"hits": [{"created_at": "2026-09-01T14:00:00.000Z"}]}
        )
    )
    act_res = await EmailActivityTimelineModule().run("alice@gmail.com")
    assert act_res[0]["status"] == "found"
    assert act_res[0]["data"]["event_count"] == 3
    assert act_res[0]["data"]["inferred_timezone_offset"] == "+02:00"

    # Google Public Calendar
    respx.get(url__regex=r"https://calendar\.google\.com/calendar/ical/.*").mock(
        return_value=httpx.Response(
            200,
            text=(
                "BEGIN:VCALENDAR\r\n"
                "X-WR-CALNAME:Alice Example\r\n"
                "X-WR-TIMEZONE:Africa/Cairo\r\n"
                "BEGIN:VEVENT\r\nDTSTART:20261101T100000Z\r\nEND:VEVENT\r\n"
                "END:VCALENDAR\r\n"
            ),
        )
    )
    cal_res = await EmailGoogleCalendarPublicModule().run("alice@gmail.com")
    assert cal_res[0]["status"] == "found"
    assert cal_res[0]["data"]["timezone"] == "Africa/Cairo"
    assert cal_res[0]["data"]["display_name"] == "Alice Example"

    # GitHub User Profile
    respx.get("https://api.github.com/users/alice").mock(
        return_value=httpx.Response(
            200,
            json={
                "login": "alice",
                "name": "Alice Dev",
                "avatar_url": "https://avatars.githubusercontent.com/u/1",
                "location": "Cairo",
                "public_repos": 24,
                "created_at": "2019-03-10T00:00:00Z",
                "updated_at": "2026-11-15T00:00:00Z",
                "html_url": "https://github.com/alice",
            },
        )
    )
    gh_res = await EmailGitHubUserProfileModule().run("alice@gmail.com")
    assert gh_res[0]["status"] == "found"
    assert gh_res[0]["data"]["username"] == "alice"
    assert gh_res[0]["data"]["location"] == "Cairo"
