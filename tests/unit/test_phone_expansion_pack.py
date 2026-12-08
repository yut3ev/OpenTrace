"""Unit tests for the Expanded Phone OSINT Pack (10 modules)."""

from __future__ import annotations

import httpx
import pytest
import respx

from opentrace.api.schemas.common import TargetType
from opentrace.modules.phone.phone_expansion_pack import (
    PhoneBreachMetadataModule,
    PhoneCallerIdDorkMatrixModule,
    PhoneDisposableVoipDetectorModule,
    PhoneGeoTimeRiskModule,
    PhoneMenaCarrierDbModule,
    PhoneMessagingDeepBridgeModule,
    PhoneOsmBusinessDirectoryModule,
    PhoneSpamReputationModule,
    get_phone_expansion_modules,
)
from opentrace.modules.registry import get_default_registry


def test_phone_expansion_pack_registered() -> None:
    pack = get_phone_expansion_modules()
    assert len(pack) == 10

    reg = get_default_registry()
    phone_mods = [m for m in reg.list_all() if TargetType.phone in m.metadata.supported_targets]
    assert len(phone_mods) >= 30


@pytest.mark.asyncio
async def test_mena_carrier_lookup_egypt_saudi_uae() -> None:
    mod = PhoneMenaCarrierDbModule()

    eg = await mod.run("+201012345678")
    assert len(eg) == 1
    assert eg[0]["status"] == "found"
    assert "Vodafone Egypt" in eg[0]["data"]["carrier"]
    assert eg[0]["data"]["country"] == "Egypt"

    sa = await mod.run("+966501234567")
    assert sa[0]["status"] == "found"
    assert "STC" in sa[0]["data"]["carrier"]

    ae = await mod.run("+971501234567")
    assert ae[0]["status"] == "found"
    assert "Etisalat" in ae[0]["data"]["carrier"]


@pytest.mark.asyncio
async def test_disposable_voip_and_dork_and_geo() -> None:
    voip = await PhoneDisposableVoipDetectorModule().run("+447012345678")
    assert len(voip) == 1
    assert voip[0]["status"] == "found"
    assert "Personal Numbering" in voip[0]["data"]["classification"]

    dorks = await PhoneCallerIdDorkMatrixModule().run("+201012345678")
    assert len(dorks) == 1
    assert dorks[0]["status"] == "info"
    assert len(dorks[0]["data"]["pivot_urls"]) >= 5

    geo = await PhoneGeoTimeRiskModule().run("+201012345678")
    assert len(geo) == 1
    assert geo[0]["data"]["itu_length_valid"] is True

    bridge = await PhoneMessagingDeepBridgeModule().run("+201012345678")
    assert len(bridge) == 1
    assert "wa.me/201012345678" in bridge[0]["data"]["messaging_links"]["whatsapp_direct"]


@pytest.mark.asyncio
@respx.mock
async def test_phone_network_modules_mocked(monkeypatch: pytest.MonkeyPatch) -> None:
    async def _noop(_url: str) -> None:
        return None

    monkeypatch.delenv("LEAKCHECK_API_KEY", raising=False)
    monkeypatch.setattr(
        "opentrace.modules.phone.phone_expansion_pack.validate_safe_url_async", _noop
    )

    # OSM Overpass mock (GET)
    respx.get(url__regex=r"https://overpass-api\.de/api/interpreter.*").mock(
        return_value=httpx.Response(
            200,
            json={
                "elements": [
                    {
                        "type": "node",
                        "id": 1001,
                        "tags": {
                            "name": "Cairo Tech Hub",
                            "phone": "+201012345678",
                            "website": "https://cairotech.example",
                        },
                    }
                ]
            },
        )
    )
    osm_res = await PhoneOsmBusinessDirectoryModule().run("+201012345678")
    assert osm_res[0]["status"] == "found"
    assert osm_res[0]["data"]["business_name"] == "Cairo Tech Hub"

    # LeakCheck public metadata mock
    respx.get(url__regex=r"https://leakcheck\.io/api/public.*").mock(
        return_value=httpx.Response(
            200,
            json={
                "success": True,
                "found": 2,
                "sources": [{"name": "SocialApp2021", "date": "2021-04"}],
                "fields": ["phone", "name"],
            },
        )
    )
    breach_res = await PhoneBreachMetadataModule().run("+201012345678")
    assert breach_res[0]["status"] == "found", breach_res[0]
    assert breach_res[0]["data"]["breach_count"] == 2

    # Spam reputation mock
    respx.get(url__regex=r"https://tellows\.com/.*").mock(
        return_value=httpx.Response(200, text="<html>Score: 8 spam telemarketer</html>")
    )
    respx.get(url__regex=r"https://www\.shouldianswer\.com/.*").mock(
        return_value=httpx.Response(200, text="<html>negative spam reports</html>")
    )
    spam_res = await PhoneSpamReputationModule().run("+201012345678")
    assert len(spam_res) == 1
    assert spam_res[0]["status"] in ("found", "info", "not_found")
