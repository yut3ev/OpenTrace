"""Unit tests for WhatsMyName adapter loader and execution."""

from __future__ import annotations

import httpx
import pytest
import respx

from opentrace.api.schemas.common import FindingStatus
from opentrace.modules.usernames.whatsmyname import (
    WhatsMyNameAdapter,
    WMNRule,
    load_curated_wmn_rules,
)


def test_load_curated_wmn_rules() -> None:
    """Verify that curated WhatsMyName rules are properly registered."""
    adapters = load_curated_wmn_rules()
    assert len(adapters) >= 4
    names = {a.rule.name for a in adapters}
    assert "Bandcamp" in names
    assert "ArchiveOrg" in names


@pytest.mark.asyncio
async def test_whatsmyname_adapter_found() -> None:
    """Verify positive profile finding with WhatsMyName adapter."""
    rule = WMNRule(
        name="ExamplePlatform",
        uri_check="https://example.com/users/{username}",
        e_code=200,
        e_string="Example User Profile",
        m_string="User not found",
        category="social",
        url_main="https://example.com",
    )
    adapter = WhatsMyNameAdapter(rule)

    async with respx.mock(base_url="https://example.com") as respx_mock:
        respx_mock.get("/users/target_user").mock(
            return_value=httpx.Response(
                200, text="<html><body>Example User Profile for target_user</body></html>"
            )
        )
        findings = await adapter.run("target_user", context={"investigation_id": "inv_123"})

    assert len(findings) == 1
    assert findings[0]["status"] == FindingStatus.found.value
    assert findings[0]["matched_identifier"] == "target_user"


@pytest.mark.asyncio
async def test_whatsmyname_adapter_soft_404_no_match() -> None:
    """Verify soft-404 detection returns no_match even on HTTP 200."""
    rule = WMNRule(
        name="ExamplePlatform",
        uri_check="https://example.com/users/{username}",
        e_code=200,
        e_string="Example User Profile",
        m_string="User not found",
        category="social",
        url_main="https://example.com",
    )
    adapter = WhatsMyNameAdapter(rule)

    async with respx.mock(base_url="https://example.com") as respx_mock:
        respx_mock.get("/users/nonexistent").mock(
            return_value=httpx.Response(
                200, text="<html><body>Sorry! User not found. Error 404</body></html>"
            )
        )
        findings = await adapter.run("nonexistent", context={"investigation_id": "inv_123"})

    assert len(findings) == 1
    assert findings[0]["status"] == FindingStatus.not_found.value
