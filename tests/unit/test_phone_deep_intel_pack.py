"""Unit tests for the Deep Phone OSINT Pack (12 additional modules -> 42 total phone sources)."""

from __future__ import annotations

import httpx
import pytest
import respx

from opentrace.api.schemas.common import TargetType
from opentrace.modules.phone.phone_deep_intel_pack import (
    PhoneDdgPublicWebIndexModule,
    PhoneDdgSocialMentionsModule,
    PhoneDeHashedBreachMetaModule,
    PhoneDisposableSmsLiveCheckModule,
    PhoneEnumE164DnsModule,
    PhoneGlobalItuRegulatorModule,
    PhoneReverseDirectoryMatrixModule,
    PhoneWikidataOrgContactModule,
    get_phone_deep_intel_modules,
)
from opentrace.modules.registry import get_default_registry


def test_phone_deep_pack_registered_42_sources() -> None:
    pack = get_phone_deep_intel_modules()
    assert len(pack) == 12

    reg = get_default_registry()
    phone_mods = [m for m in reg.list_all() if TargetType.phone in m.metadata.supported_targets]
    assert len(phone_mods) >= 42


@pytest.mark.asyncio
async def test_global_itu_regulator_and_directory_matrix() -> None:
    eg = await PhoneGlobalItuRegulatorModule().run("+201012345678")
    assert eg[0]["status"] == "found"
    assert "NTRA Egypt" in eg[0]["data"]["regulator"]

    sa = await PhoneGlobalItuRegulatorModule().run("+966501234567")
    assert sa[0]["status"] == "found"
    assert "CST Saudi Arabia" in sa[0]["data"]["regulator"]

    matrix = await PhoneReverseDirectoryMatrixModule().run("+201012345678")
    assert matrix[0]["status"] == "info"
    assert len(matrix[0]["data"]["directories"]) == 12


@pytest.mark.asyncio
@respx.mock
async def test_phone_deep_network_modules_mocked(monkeypatch: pytest.MonkeyPatch) -> None:
    async def _noop(_u: str) -> None:
        return None

    monkeypatch.setattr(
        "opentrace.modules.phone.phone_deep_intel_pack.validate_safe_url_async", _noop
    )

    # 1. DuckDuckGo public web & social & disposable SMS index mock
    respx.get(url__regex=r"https://html\.duckduckgo\.com/html/.*").mock(
        return_value=httpx.Response(
            200,
            text=(
                '<a class="result__a" href="https://example.org/contact">Cairo Company Contact</a>'
                '<a class="result__snippet">Call us on +201012345678 for inquiries.</a>'
            ),
        )
    )
    web_res = await PhoneDdgPublicWebIndexModule().run("+201012345678")
    assert web_res[0]["status"] == "found"
    assert web_res[0]["data"]["results"][0]["url"] == "https://example.org/contact"

    soc_res = await PhoneDdgSocialMentionsModule().run("+201012345678")
    assert soc_res[0]["status"] == "found"

    sms_res = await PhoneDisposableSmsLiveCheckModule().run("+201012345678")
    assert sms_res[0]["status"] == "found"
    assert sms_res[0]["data"]["is_disposable_sms"] is True

    # 2. ENUM E.164 NAPTR DNS mock
    respx.get(url__regex=r"https://cloudflare-dns\.com/dns-query.*").mock(
        return_value=httpx.Response(
            200,
            json={"Answer": [{"data": '100 10 "u" "E2U+sip" "!^.*$!sip:info@example.org!" .'}]},
        )
    )
    enum_res = await PhoneEnumE164DnsModule().run("+201012345678")
    assert enum_res[0]["status"] == "found"
    assert len(enum_res[0]["data"]["records"]) >= 1

    # 3. Wikidata org phone mock
    respx.get(url__regex=r"https://www\.wikidata\.org/w/api\.php.*").mock(
        return_value=httpx.Response(
            200,
            json={
                "query": {
                    "search": [{"title": "Q12345", "snippet": "Official telephone +201012345678"}]
                }
            },
        )
    )
    wd_res = await PhoneWikidataOrgContactModule().run("+201012345678")
    assert wd_res[0]["status"] == "found"
    assert wd_res[0]["data"]["qid"] == "Q12345"

    # 4. DeHashed BYOK metadata-only mock
    monkeypatch.setenv("DEHASHED_API_KEY", "test-key")
    monkeypatch.setenv("DEHASHED_EMAIL", "analyst@example.org")
    respx.get(url__regex=r"https://api\.dehashed\.com/search.*").mock(
        return_value=httpx.Response(
            200,
            json={
                "total": 3,
                "entries": [
                    {"database_name": "Retail2020", "password": "SHOULD_NEVER_BE_RETURNED"},
                    {"database_name": "Forum2022"},
                ],
            },
        )
    )
    dh_res = await PhoneDeHashedBreachMetaModule().run("+201012345678")
    assert dh_res[0]["status"] == "found"
    assert dh_res[0]["data"]["incident_count"] == 3
    assert dh_res[0]["data"]["redacted"] is True
    assert "SHOULD_NEVER_BE_RETURNED" not in str(dh_res)
