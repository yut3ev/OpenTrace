"""Tests for Phase 1-4 Source Expansion, Honest Statuses, and Search Profiles."""

from __future__ import annotations

from typing import Any

import pytest
import respx
from fastapi.testclient import TestClient
from httpx import Response

from opentrace.api.app import create_app
from opentrace.api.dependencies import reset_dependencies
from opentrace.api.schemas.investigation import InvestigationRequest
from opentrace.core.orchestrator import InvestigationOrchestrator
from opentrace.modules.email.extended_email import HunterVerifierEmailModule
from opentrace.modules.email.hibp import HaveIBeenPwnedEmailModule
from opentrace.modules.people.orcid_gdelt import GdeltNewsModule, OrcidPublicModule
from opentrace.modules.phone.extended_phone import PhoneHlrLookupModule
from opentrace.modules.phone.provider import AuthorizedPhoneLookupModule
from opentrace.modules.registry import ModuleRegistry, get_default_registry
from opentrace.modules.web.archives_and_corporate import (
    CommonCrawlIndexModule,
    SecEdgarCompanyModule,
    WaybackCdxModule,
)
from opentrace.storage.memory import MemoryStorage


@pytest.mark.asyncio
@respx.mock
async def test_orcid_public_module_found_and_empty() -> None:
    mod = OrcidPublicModule()
    respx.get("https://pub.orcid.org/v3.0/search/?q=Ada%20Lovelace&rows=5").mock(
        return_value=Response(
            200,
            json={
                "num-found": 1,
                "result": [
                    {
                        "orcid-identifier": {
                            "path": "0000-0001-2345-6789",
                            "uri": "https://orcid.org/0000-0001-2345-6789",
                        }
                    }
                ],
            },
        )
    )
    found = await mod.run("Ada Lovelace")
    assert len(found) == 1
    assert found[0]["status"] == "found"
    assert found[0]["data"]["entity_kind"] == "academic_author"

    respx.get("https://pub.orcid.org/v3.0/search/?q=NoSuchPerson&rows=5").mock(
        return_value=Response(200, json={"num-found": 0, "result": []})
    )
    empty = await mod.run("NoSuchPerson")
    assert empty[0]["status"] == "not_found"


@pytest.mark.asyncio
@respx.mock
async def test_gdelt_news_module() -> None:
    mod = GdeltNewsModule()
    respx.get(
        "https://api.gdeltproject.org/api/v2/doc/doc?query=%22OpenTrace%22&mode=artlist&maxrecords=5&format=json"
    ).mock(
        return_value=Response(
            200,
            json={
                "articles": [
                    {
                        "title": "OpenTrace Release",
                        "url": "https://news.example.com/opentrace",
                        "domain": "news.example.com",
                        "seendate": "20261130T000000Z",
                        "sourcecountry": "US",
                    }
                ]
            },
        )
    )
    res = await mod.run("OpenTrace")
    assert len(res) == 1
    assert res[0]["status"] == "info"
    assert res[0]["data"]["article_count"] == 1


@pytest.mark.asyncio
@respx.mock
async def test_wayback_commoncrawl_and_sec_edgar() -> None:
    wb = WaybackCdxModule()
    respx.get(
        "https://web.archive.org/cdx/search/cdx?url=example.com&output=json&limit=10&fl=timestamp,original,statuscode,mimetype"
    ).mock(
        return_value=Response(
            200,
            json=[
                ["timestamp", "original", "statuscode", "mimetype"],
                ["20250101000000", "https://example.com/", "200", "text/html"],
            ],
        )
    )
    wb_res = await wb.run("https://example.com/path")
    assert wb_res[0]["status"] == "found"
    assert wb_res[0]["data"]["snapshot_count"] == 1

    cc = CommonCrawlIndexModule()
    respx.get(
        "https://index.commoncrawl.org/CC-MAIN-2024-51-index?url=example.com/%2A&output=json&limit=5"
    ).mock(return_value=Response(404))
    cc_res = await cc.run("example.com")
    assert cc_res[0]["status"] == "not_found"

    sec = SecEdgarCompanyModule()
    respx.get("https://efts.sec.gov/LATEST/search-index?q=Acme%20Corp").mock(
        return_value=Response(
            200,
            json={
                "hits": {
                    "hits": [
                        {
                            "_id": "0001",
                            "_source": {
                                "display_names": ["Acme Corp"],
                                "form": "10-K",
                                "file_date": "2025-02-01",
                            },
                        }
                    ]
                }
            },
        )
    )
    sec_res = await sec.run("Acme Corp")
    assert sec_res[0]["status"] == "info"
    assert sec_res[0]["data"]["entity_kind"] == "organization"


def test_honest_requires_api_key_status() -> None:
    for mod in (
        HaveIBeenPwnedEmailModule(),
        HunterVerifierEmailModule(),
        PhoneHlrLookupModule(),
        AuthorizedPhoneLookupModule(),
    ):
        assert mod.requires_api_key is True
        assert mod.effective_status() == "requires_api_key"


@pytest.mark.asyncio
async def test_orchestrator_skips_unconfigured_api_key_in_standard_profile() -> None:
    reg = ModuleRegistry()
    reg.register(HaveIBeenPwnedEmailModule())
    orch = InvestigationOrchestrator(registry=reg, storage=MemoryStorage())

    resp = await orch.run_investigation(
        InvestigationRequest(email="alice@example.com", profile="standard")
    )
    assert any("requires API key" in w for w in resp.warnings)


def test_dynamic_stats_and_modules_api(monkeypatch: Any) -> None:
    monkeypatch.setenv("OPENTRACE_STORAGE_MODE", "memory")
    monkeypatch.setenv("OPENTRACE_REQUIRE_AUTH", "false")
    reset_dependencies()

    app = create_app()
    client = TestClient(app)

    stats = client.get("/api/v1/stats").json()
    assert stats["total_active_modules"] == len(get_default_registry().list_all())
    assert stats["requires_api_key_count"] >= 4
    assert "adapters_by_target" in stats
    assert stats["adapters_by_target"]["web"] >= 6

    mods = client.get("/api/v1/modules").json()
    hibp = next(m for m in mods if m["id"] == "email.hibp")
    assert hibp["requires_api_key"] is True
    assert hibp["implementation_status"] == "requires_api_key"
