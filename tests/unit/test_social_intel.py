"""Unit tests for Facebook, Instagram, and Telegram Social Deep Intel & Authenticity Analyzer."""

from __future__ import annotations

import httpx
import pytest
from fastapi.testclient import TestClient

from opentrace.api.app import app
from opentrace.core.social_intel import analyze_social_account, normalize_social_handle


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
