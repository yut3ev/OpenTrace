"""Comprehensive tests for the OpenTrace Telegram Intelligence Module."""

from __future__ import annotations

from typing import Any

import pytest
import respx
from fastapi.testclient import TestClient
from httpx import Response

from opentrace.api.app import create_app
from opentrace.api.dependencies import reset_dependencies
from opentrace.modules.registry import get_default_registry
from opentrace.modules.telegram.authorized import (
    fetch_via_bot_api,
    redact_telegram_secrets,
    validate_authorized_scope,
)
from opentrace.modules.telegram.gift_network import build_gift_and_channel_graph
from opentrace.modules.telegram.models import (
    TelegramIdentifierKind,
    TelegramSearchMode,
    TelegramSearchRequest,
)
from opentrace.modules.telegram.orchestrator import (
    TelegramIntelligenceModule,
    TelegramIntelligenceOrchestrator,
)
from opentrace.modules.telegram.parser import (
    normalize_telegram_input,
    parse_public_channel_preview,
    parse_public_profile_html,
)

SAMPLE_PROFILE_HTML = """
<html><body>
  <div class="tgme_page_title"><span>Sample Researcher</span></div>
  <div class="tgme_page_description">Security researcher. Site: https://research.example.org Channel: https://t.me/sample_chan</div>
  <img class="tgme_page_photo_image" src="https://cdn.example.org/avatar.jpg" />
</body></html>
"""

SAMPLE_CHANNEL_HTML = """
<html><body>
  <div class="tgme_channel_info_header_title"><span>Sample Intel Channel</span></div>
  <div class="tgme_channel_info_description">Public OSINT feed</div>
  <div class="tgme_channel_info_counter"><span class="counter_value">12.5K</span></div>
  <div class="tgme_widget_message" data-post="sample_chan/101">
    <div class="tgme_widget_message_text">Alert on https://example.com #osint #cti</div>
    <time datetime="2026-11-29T12:00:00+00:00"></time>
    <span class="tgme_widget_message_views">4.2K</span>
    <span class="tgme_reaction"><i>🔥</i><b>15</b></span>
    <a class="tgme_widget_message_photo_wrap" style="background-image:url('https://cdn.example.org/img1.jpg')"></a>
  </div>
  <div class="tgme_widget_message" data-post="sample_chan/101">
    <div class="tgme_widget_message_text">Duplicate post id</div>
  </div>
  <div class="tgme_widget_message" data-post="sample_chan/102">
    <div class="tgme_widget_message_text">Cross ref https://t.me/partner_chan #osint</div>
    <time datetime="2026-11-29T13:00:00+00:00"></time>
    <span class="tgme_widget_message_views">900</span>
  </div>
  <div class="tgme_widget_message" data-post="sample_chan/103">
    <div class="tgme_widget_message_text">This message was deleted</div>
  </div>
</body></html>
"""


def test_telegram_module_registered() -> None:
    ids = {m.metadata.id for m in get_default_registry().list_all()}
    assert "telegram.intelligence" in ids


def test_input_normalization_variants() -> None:
    assert normalize_telegram_input("@Sample_User") == (
        "sample_user",
        TelegramIdentifierKind.username,
    )
    assert normalize_telegram_input("https://t.me/s/Sample_Chan") == (
        "sample_chan",
        TelegramIdentifierKind.channel_url,
    )
    assert normalize_telegram_input("123456789") == ("123456789", TelegramIdentifierKind.numeric_id)
    assert normalize_telegram_input("bad!")[1] == TelegramIdentifierKind.unknown


def test_public_profile_and_channel_parsing_with_dedup() -> None:
    profile = parse_public_profile_html(
        SAMPLE_PROFILE_HTML, "sample_user", "https://t.me/sample_user"
    )
    assert profile is not None
    assert profile.display_name == "Sample Researcher"
    assert any(link == "https://research.example.org" for link in profile.exposed_links)
    assert "sample_chan" in profile.published_channels

    chan, posts = parse_public_channel_preview(SAMPLE_CHANNEL_HTML, "sample_chan")
    assert chan.title == "Sample Intel Channel"
    assert chan.subscribers_count == 12500
    # 101 duplicated -> kept once; 103 deleted -> excluded; leaves 101 and 102
    assert len(posts) == 2
    assert posts[0].views == 4200
    assert posts[0].reactions == {"🔥": 15}
    assert posts[0].media_refs == ["https://cdn.example.org/img1.jpg"]


@pytest.mark.asyncio
@respx.mock
async def test_orchestrator_numeric_id_honest_explanation() -> None:
    orch = TelegramIntelligenceOrchestrator()
    report = await orch.investigate(
        TelegramSearchRequest(query="987654321", mode=TelegramSearchMode.user_profile)
    )
    assert report.status == "partial"
    assert report.partial_results is True
    assert report.resolution_explanation is not None
    assert "cannot be resolved" in report.resolution_explanation


@pytest.mark.asyncio
@respx.mock
async def test_orchestrator_public_collection_analytics_gift_and_exports() -> None:
    respx.get("https://t.me/sample_chan").mock(return_value=Response(200, text=SAMPLE_PROFILE_HTML))
    respx.get("https://t.me/s/sample_chan").mock(
        return_value=Response(200, text=SAMPLE_CHANNEL_HTML)
    )

    orch = TelegramIntelligenceOrchestrator()
    report = await orch.investigate(
        TelegramSearchRequest(
            query="https://t.me/s/sample_chan", mode=TelegramSearchMode.public_channel
        )
    )
    assert report.status == "found"
    assert len(report.channels) == 1
    assert len(report.posts) == 2
    assert report.analytics.unique_posts == 2
    assert "partner_chan" in report.analytics.cross_referenced_channels
    assert len(report.gift_edges) >= 1

    # Gift network explicit event support
    edges = build_gift_and_channel_graph(
        report.user_profile,
        report.channels,
        report.posts,
        raw_gift_events=[
            {
                "sender_id": "tg:user:a",
                "recipient_id": "tg:user:b",
                "gift_name": "Star Gift",
                "provenance_url": "https://t.me/sample_chan/101",
            }
        ],
    )
    assert any(e.relation_type == "PUBLIC_GIFT_TRANSFER" for e in edges)

    # JSON & CSV exports
    json_out = orch.export_json(report)
    assert '"sample_chan"' in json_out
    csv_out = orch.export_csv(report)
    assert "post_id,channel_username" in csv_out
    assert "sample_chan" in csv_out


@pytest.mark.asyncio
@respx.mock
async def test_rate_limit_and_provider_failures() -> None:
    respx.get("https://t.me/rate_chan").mock(return_value=Response(429))
    respx.get("https://t.me/s/rate_chan").mock(return_value=Response(429))

    orch = TelegramIntelligenceOrchestrator()
    report = await orch.investigate(TelegramSearchRequest(query="rate_chan"))
    assert report.status == "rate_limited"
    assert report.partial_results is True
    assert report.source_statuses["telegram_public_profile"] == "rate_limited"
    assert report.source_statuses["telegram_public_channel"] == "rate_limited"


@pytest.mark.asyncio
async def test_authorization_scope_missing_credentials_and_secret_redaction(
    monkeypatch: Any,
) -> None:
    # 1. Scope blocked without approval
    req_unapproved = TelegramSearchRequest(
        query="private_chan", mode=TelegramSearchMode.authorized_analysis
    )
    ok, msg, _ = validate_authorized_scope(req_unapproved, "private_chan")
    assert ok is False
    assert "authorized_scope_approved" in (msg or "")

    # 2. Scope blocked when target not in allowed_chat_ids
    req_wrong_scope = TelegramSearchRequest(
        query="other_chan",
        mode=TelegramSearchMode.authorized_analysis,
        authorized_scope_approved=True,
        allowed_chat_ids=["approved_chan"],
    )
    ok2, msg2, _ = validate_authorized_scope(req_wrong_scope, "other_chan")
    assert ok2 is False
    assert "outside the approved" in (msg2 or "")

    # 3. Missing TELEGRAM_BOT_TOKEN returns requires_api_key
    monkeypatch.delenv("TELEGRAM_BOT_TOKEN", raising=False)
    info, status = await fetch_via_bot_api("approved_chan")
    assert info is None
    assert status == "requires_api_key"

    # 4. Secret redaction
    redacted = redact_telegram_secrets(
        "Failed with token 123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890 and api_hash=secret123"
    )
    assert "ABCDEFGHIJKLMNOPQRSTUVWXYZ" not in redacted
    assert "secret123" not in redacted
    assert "[REDACTED_TELEGRAM_CREDENTIAL]" in redacted


@pytest.mark.asyncio
@respx.mock
async def test_telegram_module_adapter_and_api_routes(monkeypatch: Any) -> None:
    respx.get("https://t.me/sample_chan").mock(return_value=Response(200, text=SAMPLE_PROFILE_HTML))
    respx.get("https://t.me/s/sample_chan").mock(
        return_value=Response(200, text=SAMPLE_CHANNEL_HTML)
    )

    mod = TelegramIntelligenceModule()
    findings = await mod.run("sample_chan", context={"investigation_id": "inv-tg-1"})
    assert len(findings) == 1
    assert findings[0]["status"] == "found"

    monkeypatch.setenv("OPENTRACE_STORAGE_MODE", "memory")
    monkeypatch.setenv("OPENTRACE_REQUIRE_AUTH", "false")
    reset_dependencies()
    app = create_app()
    client = TestClient(app)

    src_resp = client.get("/api/v1/telegram/sources")
    assert src_resp.status_code == 200
    assert len(src_resp.json()["repositories"]) >= 35

    inv_resp = client.post(
        "/api/v1/telegram/investigate",
        json={"query": "sample_chan", "mode": "public_channel"},
    )
    assert inv_resp.status_code == 200
    assert inv_resp.json()["normalized_identifier"] == "sample_chan"

    exp_resp = client.post(
        "/api/v1/telegram/export?fmt=csv",
        json={"query": "sample_chan", "mode": "public_channel"},
    )
    assert exp_resp.status_code == 200
    assert "post_id,channel_username" in exp_resp.text


@pytest.mark.asyncio
async def test_telegram_self_test_endpoint(monkeypatch: Any) -> None:
    monkeypatch.setenv("OPENTRACE_STORAGE_MODE", "memory")
    monkeypatch.setenv("OPENTRACE_REQUIRE_AUTH", "false")
    reset_dependencies()
    app = create_app()
    client = TestClient(app)

    resp = client.post("/api/v1/telegram/self-test")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] in ("healthy", "degraded")
    assert "silvertgosint" in data["engines"]
    assert "telegraphite_tme_s" in data["engines"]
    assert "telerecon" in data["engines"]
    assert "tosint" in data["engines"]
    assert data["total_latency_ms"] >= 0


def test_forwarded_from_and_mention_analytics() -> None:
    html = """
    <html><body>
      <div class="tgme_channel_info_header_title"><span>Forward Source</span></div>
      <div class="tgme_widget_message" data-post="fwd_chan/50">
        <div class="tgme_widget_message_forwarded_from_name">
          <a class="tgme_widget_message_forwarded_from_name_link" href="https://t.me/orig_channel">Original Channel</a>
        </div>
        <div class="tgme_widget_message_text">Forwarded message with mention @alice and link https://t.me/another_chan</div>
        <time datetime="2026-11-29T10:00:00+00:00"></time>
        <span class="tgme_widget_message_views">100</span>
      </div>
    </body></html>
    """
    chan, posts = parse_public_channel_preview(html, "fwd_chan")
    assert len(posts) == 1
    assert posts[0].forwarded_from == "Original Channel"

    from opentrace.modules.telegram.analytics import analyze_posts

    _, analytics = analyze_posts(posts)
    assert "alice" in analytics.mentioned_usernames
    assert "https://t.me/another_chan" in analytics.telegram_channel_urls


@pytest.mark.asyncio
@respx.mock
async def test_public_channel_pagination_cursor() -> None:
    page1 = """
    <html><body>
      <div class="tgme_channel_info_header_title"><span>Paging Channel</span></div>
      <div class="tgme_widget_message" data-post="page_chan/100">
        <div class="tgme_widget_message_text">Post 100</div>
        <time datetime="2026-11-29T12:00:00+00:00"></time>
      </div>
      <div class="tgme_widget_message" data-post="page_chan/90">
        <div class="tgme_widget_message_text">Post 90</div>
        <time datetime="2026-11-29T11:00:00+00:00"></time>
      </div>
    </body></html>
    """
    page2 = """
    <html><body>
      <div class="tgme_channel_info_header_title"><span>Paging Channel</span></div>
      <div class="tgme_widget_message" data-post="page_chan/80">
        <div class="tgme_widget_message_text">Post 80</div>
        <time datetime="2026-11-29T10:00:00+00:00"></time>
      </div>
    </body></html>
    """
    respx.get("https://t.me/s/page_chan?before=90").mock(return_value=Response(200, text=page2))
    respx.get("https://t.me/s/page_chan").mock(return_value=Response(200, text=page1))
    respx.get("https://t.me/page_chan").mock(return_value=Response(200, text=SAMPLE_PROFILE_HTML))

    orch = TelegramIntelligenceOrchestrator()
    report = await orch.investigate(TelegramSearchRequest(query="page_chan", max_posts=30))
    assert report.status == "found"
    post_ids = [p.post_id for p in report.posts]
    assert "100" in post_ids
    assert "90" in post_ids
    assert "80" in post_ids


@pytest.mark.asyncio
@respx.mock
async def test_not_found_execution_status() -> None:
    not_found_html = """
    <html><body>
      <div class="tgme_page_icon"><i class="tgme_icon_user"></i></div>
      <div class="tgme_page_extra">If you have Telegram, you can contact @doesnotexist_99.</div>
    </body></html>
    """
    respx.get("https://t.me/doesnotexist_99").mock(return_value=Response(200, text=not_found_html))
    respx.get("https://t.me/s/doesnotexist_99").mock(return_value=Response(404))

    orch = TelegramIntelligenceOrchestrator()
    report = await orch.investigate(TelegramSearchRequest(query="doesnotexist_99"))
    assert report.status == "not_found"
    assert len(report.posts) == 0
    assert report.user_profile is None
