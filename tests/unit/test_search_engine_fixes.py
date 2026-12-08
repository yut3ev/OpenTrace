"""Unit tests for search normalization, unified query auto-detection, and web search extractors."""

from __future__ import annotations

import httpx
import pytest
import respx

from opentrace.api.schemas.investigation import InvestigationRequest
from opentrace.core.normalization import (
    normalize_ip,
    normalize_phone,
    normalize_username,
)
from opentrace.modules.web.search import DuckDuckGoInstantModule, OpenWebSearchModule


def test_normalization_handles_real_world_formats() -> None:
    # Local MENA / international 00 / bare country code phone numbers
    assert normalize_phone("01012345678") == "+201012345678"
    assert normalize_phone("00201012345678") == "+201012345678"
    assert normalize_phone("201012345678") == "+201012345678"
    assert normalize_phone("0501234567") == "+966501234567"

    # Username with @ or pasted URL
    assert normalize_username("@Ahmed_Dev") == "ahmed_dev"
    assert normalize_username("https://github.com/ahmed_dev") == "ahmed_dev"

    # IP with scheme/port or IPv6 brackets
    assert normalize_ip("http://8.8.8.8:443/path") == "8.8.8.8"
    assert normalize_ip("[2001:4860:4860::8888]") == "2001:4860:4860::8888"


def test_unified_query_auto_detection() -> None:
    r_email = InvestigationRequest(query="alice@gmail.com")
    assert r_email.email == "alice@gmail.com"

    r_ip = InvestigationRequest(query="1.1.1.1")
    assert r_ip.ip == "1.1.1.1"

    r_phone = InvestigationRequest(query="+201012345678")
    assert r_phone.phone == "+201012345678"

    r_web = InvestigationRequest(query="example.com")
    assert r_web.web == "example.com"

    r_name = InvestigationRequest(query="محمد صلاح")
    assert r_name.name == "محمد صلاح"

    r_user = InvestigationRequest(query="octocat")
    assert r_user.username == "octocat"


@pytest.mark.asyncio
@respx.mock
async def test_web_search_modules_extract_results_and_handle_202() -> None:
    respx.get(url__regex=r"https://api\.duckduckgo\.com/.*").mock(
        return_value=httpx.Response(202, text="")
    )
    ddg_res = await DuckDuckGoInstantModule().run("obscure_handle_xyz")
    assert ddg_res[0]["status"] == "not_found"
    assert ddg_res[0]["source_status"] == "no_match"

    respx.get(url__regex=r"https://html\.duckduckgo\.com/html/.*").mock(
        return_value=httpx.Response(
            200,
            text=(
                '<a class="result__a" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fexample.org%2Fprofile">'
                "Example Profile Page</a>"
                '<a class="result__snippet">Public OSINT researcher profile snippet.</a>'
            ),
        )
    )
    open_res = await OpenWebSearchModule().run("Example Profile")
    assert open_res[0]["status"] == "found"
    assert len(open_res[0]["data"]["results"]) == 1
    assert open_res[0]["data"]["results"][0]["url"] == "https://example.org/profile"
