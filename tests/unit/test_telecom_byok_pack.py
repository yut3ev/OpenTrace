"""Unit tests for the Authorized BYOK Telecom & Caller-ID Pack (Twilio, Vonage, AbstractAPI, IPQS)."""

from __future__ import annotations

import httpx
import pytest
import respx

from opentrace.api.schemas.common import TargetType
from opentrace.core.vault import SUPPORTED_BYOK_KEYS
from opentrace.modules.phone.telecom_byok_pack import (
    PhoneAbstractApiModule,
    PhoneIpqsReputationModule,
    PhoneTwilioLookupV2Module,
    PhoneVonageNumberInsightModule,
    get_telecom_byok_modules,
)
from opentrace.modules.registry import get_default_registry


def test_telecom_byok_pack_registered_and_vault_keys_present() -> None:
    pack = get_telecom_byok_modules()
    assert len(pack) == 4

    reg = get_default_registry()
    phone_mods = [m for m in reg.list_all() if TargetType.phone in m.metadata.supported_targets]
    assert len(phone_mods) >= 46

    key_names = {k["name"] for k in SUPPORTED_BYOK_KEYS}
    for req_key in (
        "TWILIO_ACCOUNT_SID",
        "TWILIO_AUTH_TOKEN",
        "VONAGE_API_KEY",
        "VONAGE_API_SECRET",
        "ABSTRACT_PHONE_API_KEY",
        "IPQS_API_KEY",
    ):
        assert req_key in key_names


@pytest.mark.asyncio
@respx.mock
async def test_telecom_byok_modules_mocked(monkeypatch: pytest.MonkeyPatch) -> None:
    async def _noop(_u: str) -> None:
        return None

    monkeypatch.setattr("opentrace.modules.phone.telecom_byok_pack.validate_safe_url_async", _noop)

    # 1. Twilio Lookup v2
    monkeypatch.setenv("TWILIO_ACCOUNT_SID", "AC_TEST")
    monkeypatch.setenv("TWILIO_AUTH_TOKEN", "TOK_TEST")
    respx.get(url__regex=r"https://lookups\.twilio\.com/v2/PhoneNumbers/.*").mock(
        return_value=httpx.Response(
            200,
            json={
                "valid": True,
                "country_code": "EG",
                "line_type_intelligence": {
                    "carrier_name": "Vodafone Egypt",
                    "type": "mobile",
                    "mobile_country_code": "602",
                    "mobile_network_code": "02",
                },
                "caller_name": {"caller_name": "CAIRO TECH", "caller_type": "BUSINESS"},
            },
        )
    )
    tw_mod = PhoneTwilioLookupV2Module()
    assert tw_mod.is_configured() is True
    tw_res = await tw_mod.run("+201012345678")
    assert tw_res[0]["status"] == "found"
    assert tw_res[0]["data"]["carrier_name"] == "Vodafone Egypt"
    assert tw_res[0]["data"]["caller_name"] == "CAIRO TECH"

    # 2. Vonage Number Insight
    monkeypatch.setenv("VONAGE_API_KEY", "V_KEY")
    monkeypatch.setenv("VONAGE_API_SECRET", "V_SEC")
    respx.get(url__regex=r"https://api\.nexmo\.com/ni/standard/json.*").mock(
        return_value=httpx.Response(
            200,
            json={
                "country_name": "Egypt",
                "ported": "ported",
                "current_carrier": {"name": "Orange Egypt", "network_type": "mobile"},
                "original_carrier": {"name": "Vodafone Egypt"},
            },
        )
    )
    vg_res = await PhoneVonageNumberInsightModule().run("+201012345678")
    assert vg_res[0]["status"] == "found"
    assert vg_res[0]["data"]["ported"] == "ported"
    assert vg_res[0]["data"]["current_carrier"] == "Orange Egypt"

    # 3. AbstractAPI Phone
    monkeypatch.setenv("ABSTRACT_PHONE_API_KEY", "ABS_KEY")
    respx.get(url__regex=r"https://phonevalidation\.abstractapi\.com/v1/.*").mock(
        return_value=httpx.Response(
            200,
            json={
                "valid": True,
                "carrier": "Vodafone Egypt",
                "type": "mobile",
                "location": "Cairo",
                "country": {"name": "Egypt"},
            },
        )
    )
    ab_res = await PhoneAbstractApiModule().run("+201012345678")
    assert ab_res[0]["status"] == "found"
    assert ab_res[0]["data"]["location"] == "Cairo"

    # 4. IPQualityScore Phone
    monkeypatch.setenv("IPQS_API_KEY", "IPQS_KEY")
    respx.get(url__regex=r"https://www\.ipqualityscore\.com/api/json/phone/.*").mock(
        return_value=httpx.Response(
            200,
            json={
                "fraud_score": 15,
                "carrier": "Vodafone Egypt",
                "VOIP": False,
                "prepaid": False,
                "active": True,
                "spammer": False,
                "city": "Cairo",
            },
        )
    )
    ipqs_res = await PhoneIpqsReputationModule().run("+201012345678")
    assert ipqs_res[0]["status"] == "found"
    assert ipqs_res[0]["data"]["fraud_score"] == 15
    assert ipqs_res[0]["data"]["active"] is True
