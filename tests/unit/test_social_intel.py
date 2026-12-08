"""Unit tests for Facebook, Instagram, and Telegram Social Deep Intel & Authenticity Analyzer."""

from __future__ import annotations

import httpx
import pytest
from fastapi.testclient import TestClient

from opentrace.api.app import app
from opentrace.core.social_intel import (
    analyze_social_account,
    detect_social_input_type,
    normalize_social_handle,
)


def test_normalize_social_handle() -> None:
    assert (
        normalize_social_handle("instagram", "https://www.instagram.com/alice_sec/") == "alice_sec"
    )
    assert normalize_social_handle("telegram", "https://t.me/s/osint_feed") == "osint_feed"
    assert normalize_social_handle("facebook", "https://www.facebook.com/john.doe") == "john.doe"


@pytest.mark.asyncio
async def test_telegram_channel_intel_and_relationships(monkeypatch: pytest.MonkeyPatch) -> None:
    async def _noop(_u: str) -> None:
        return None

    monkeypatch.setattr("opentrace.core.social_intel.validate_safe_url_async", _noop)

    def _handler(req: httpx.Request) -> httpx.Response:
        u = str(req.url)
        if u == "https://t.me/osint_daily":
            return httpx.Response(
                200,
                text=(
                    '<html><head><meta property="og:image" content="https://cdn.t.me/av.jpg"></head>'
                    '<body><div class="tgme_page_title">OSINT Daily</div>'
                    '<div class="tgme_page_extra">12 450 subscribers</div>'
                    '<div class="tgme_page_description">Curated threat intel by @lead_analyst</div></body></html>'
                ),
            )
        if u == "https://t.me/s/osint_daily":
            return httpx.Response(
                200,
                text=(
                    '<div class="tgme_widget_message_text">New report with @partner_ops https://example.org/rep</div>'
                    '<a class="tgme_widget_message_forwarded_from_name" href="https://t.me/upstream_intel">Upstream</a>'
                ),
            )
        return httpx.Response(404)

    res = await analyze_social_account(
        "telegram",
        "osint_daily",
        transport=httpx.MockTransport(_handler),
    )
    assert res["entity_kind"] == "channel"
    assert res["metrics"]["followers_or_subscribers"] == 12450
    assert "lead_analyst" in res["relationships"]["mentioned_handles"]
    assert "partner_ops" in res["relationships"]["mentioned_handles"]
    assert "https://t.me/upstream_intel" in res["relationships"]["forwarded_channels"]
    assert "https://example.org/rep" in res["relationships"]["outbound_links"]
    assert "google_lens" in res["avatar_reverse_search"]


@pytest.mark.asyncio
async def test_instagram_fake_followers_and_facebook_clone_flags(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def _noop(_u: str) -> None:
        return None

    monkeypatch.setattr("opentrace.core.social_intel.validate_safe_url_async", _noop)

    def _ig_handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            text=(
                "<html><head>"
                '<meta property="og:title" content="Crypto Guru (@guru998877)">'
                '<meta property="og:description" content="50K Followers, 120 Following, 2 Posts - Guaranteed profit DM for recovery">'
                '<meta property="og:image" content="https://cdn.ig/av.jpg">'
                "</head></html>"
            ),
        )

    ig = await analyze_social_account(
        "instagram",
        "guru998877",
        avg_likes=15,
        account_age_days=10,
        transport=httpx.MockTransport(_ig_handler),
    )
    assert ig["metrics"]["followers_or_subscribers"] == 50000
    assert ig["authenticity"]["verdict"] == "high_fake_or_clone_risk"
    assert len(ig["authenticity"]["red_flags"]) >= 3

    def _fb_handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(403, text="Login required")

    fb = await analyze_social_account(
        "facebook",
        "john_clone_987654",
        followers=12,
        following=1200,
        account_age_days=5,
        transport=httpx.MockTransport(_fb_handler),
    )
    assert fb["access_status"] == "login_wall_or_rate_limited"
    assert fb["authenticity"]["verdict"] == "high_fake_or_clone_risk"


def test_social_analyze_api_endpoint(monkeypatch: pytest.MonkeyPatch) -> None:
    async def _fake_analyze(*args: object, **kwargs: object) -> dict[str, object]:
        return {
            "platform": "instagram",
            "handle": "alice",
            "profile_url": "https://www.instagram.com/alice/",
            "access_status": "public_metadata_fetched",
            "entity_kind": "profile",
            "verified": False,
            "display_name": "Alice",
            "bio": "Photographer",
            "avatar_url": None,
            "avatar_reverse_search": {},
            "metrics": {"followers_or_subscribers": 1200, "following": 300, "posts": 45},
            "authenticity": {
                "authenticity_score": 92,
                "risk_score": 8,
                "verdict": "likely_authentic",
                "engagement_rate_pct": 4.2,
                "red_flags": [],
                "positive_signals": ["Organic follower-to-following balance."],
            },
            "relationships": {
                "mentioned_handles": [],
                "forwarded_channels": [],
                "outbound_links": [],
            },
            "recent_public_posts": [],
        }

    monkeypatch.setattr("opentrace.api.routes.analytics.analyze_social_account", _fake_analyze)
    client = TestClient(app)
    resp = client.post(
        "/api/v1/analytics/social-analyze",
        json={"platform": "instagram", "handle_or_url": "alice"},
    )
    assert resp.status_code == 200
    assert resp.json()["authenticity"]["verdict"] == "likely_authentic"


@pytest.mark.asyncio
async def test_instagram_login_wall_reports_insufficient_data_honestly(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def _noop(_u: str) -> None:
        return None

    monkeypatch.setattr("opentrace.core.social_intel.validate_safe_url_async", _noop)

    def _shell_handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            text='<html><head><meta property="og:title" content="Instagram"></head><body></body></html>',
        )

    res = await analyze_social_account(
        "instagram",
        "hager__.salehh",
        transport=httpx.MockTransport(_shell_handler),
    )
    assert res["access_status"] == "login_wall_or_restricted"
    assert res["authenticity"]["verdict"] == "insufficient_public_data"
    assert res["authenticity"]["authenticity_score"] is None
    assert res["note"] is not None


@pytest.mark.asyncio
async def test_multi_input_email_phone_name_and_ddg_hydration(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def _noop(_u: str) -> None:
        return None

    monkeypatch.setattr("opentrace.core.social_intel.validate_safe_url_async", _noop)

    assert detect_social_input_type("alice@gmail.com") == "email"
    assert detect_social_input_type("+201012345678") == "phone"
    assert detect_social_input_type("Mohamed Salah") == "name"
    assert detect_social_input_type("https://instagram.com/mosalah/") == "url"
    assert detect_social_input_type("mosalah") == "username"

    def _multi_handler(req: httpx.Request) -> httpx.Response:
        u = str(req.url)
        host = req.url.host or ""
        if host.endswith("instagram.com"):
            # Simulate Instagram login wall
            return httpx.Response(403, text="Login required")
        if "duckduckgo.com/html" in u:
            return httpx.Response(
                200,
                text=(
                    '<a class="result__a" href="https://www.instagram.com/mosalah/">'
                    "Mohamed Salah (@mosalah) • Instagram photos and videos</a>"
                    '<a class="result__snippet">'
                    "63M Followers, 120 Following, 950 Posts - Footballer for Liverpool FC & Egypt"
                    "</a>"
                ),
            )
        if "web.archive.org/cdx" in u:
            return httpx.Response(
                200,
                json=[
                    ["timestamp", "statuscode", "original"],
                    ["20180501120000", "200", "https://www.instagram.com/mosalah/"],
                    ["20240101120000", "200", "https://www.instagram.com/mosalah/"],
                ],
            )
        if "wikidata.org" in u and "wbsearchentities" in u:
            return httpx.Response(200, json={"search": [{"id": "Q4747500"}]})
        if "wikidata.org" in u and "wbgetentities" in u:
            return httpx.Response(
                200,
                json={
                    "entities": {
                        "Q4747500": {
                            "labels": {"en": {"value": "Mohamed Salah"}},
                            "descriptions": {"en": {"value": "Egyptian footballer"}},
                            "claims": {
                                "P2003": [{"mainsnak": {"datavalue": {"value": "mosalah"}}}],
                                "P2013": [{"mainsnak": {"datavalue": {"value": "momosalah"}}}],
                            },
                        }
                    }
                },
            )
        if "gravatar.com/avatar" in u:
            return httpx.Response(200, headers={"content-type": "image/jpeg"})
        return httpx.Response(404)

    # 1. Name query hydrates from Wikidata + DuckDuckGo + Wayback despite IG 403 login wall!
    name_res = await analyze_social_account(
        "instagram",
        "Mohamed Salah",
        transport=httpx.MockTransport(_multi_handler),
    )
    assert name_res["input_type"] == "name"
    assert name_res["handle"] == "mosalah"
    assert name_res["access_status"] == "indexed_public_metadata"
    assert name_res["metrics"]["followers_or_subscribers"] == 63_000_000
    assert name_res["archive_intel"]["first_archived"] == "2018-05-01"
    assert len(name_res["discovered_profiles"]) >= 1
    assert "meta_ad_library" in name_res["pivot_links"]

    # 2. Phone query enriches MENA carrier + Telegram/WhatsApp bridges
    phone_res = await analyze_social_account(
        "telegram",
        "+201012345678",
        transport=httpx.MockTransport(lambda _r: httpx.Response(404)),
    )
    assert phone_res["input_type"] == "phone"
    assert phone_res["identity_context"]["carrier"] == "Vodafone Egypt"
    assert "telegram_phone_bridge" in phone_res["pivot_links"]

    # 3. Email query resolves provider + Gravatar avatar
    email_res = await analyze_social_account(
        "facebook",
        "alice.dev@gmail.com",
        transport=httpx.MockTransport(_multi_handler),
    )
    assert email_res["input_type"] == "email"
    assert email_res["identity_context"]["provider_family"] == "google"
    assert email_res["avatar_url"] and "gravatar.com" in email_res["avatar_url"]
