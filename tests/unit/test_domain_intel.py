"""Unit tests for Domain and Organization Intelligence Module."""

from __future__ import annotations

import httpx
import pytest
import respx

from opentrace.api.schemas.common import FindingStatus
from opentrace.modules.web.domain_intel import DomainIntelligenceModule


@pytest.mark.asyncio
async def test_domain_intelligence_crt_sh_parsing(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify crt.sh Certificate Transparency discovery."""
    module = DomainIntelligenceModule()

    # Mock socket getaddrinfo (accepting optional family/type/proto/flags args from asyncio)
    def fake_getaddrinfo(
        host: str, port: int | None, *_args: object, **_kwargs: object
    ) -> list[tuple[int, int, int, str, tuple[str, int]]]:
        return [(2, 1, 6, "", ("93.184.216.34", 0))]

    monkeypatch.setattr("socket.getaddrinfo", fake_getaddrinfo)

    crt_data = [
        {"name_value": "api.example.com\nexample.com"},
        {"name_value": "mail.example.com"},
    ]

    async with respx.mock(assert_all_called=True) as respx_mock:
        respx_mock.get("https://crt.sh/").mock(return_value=httpx.Response(200, json=crt_data))
        respx_mock.get("https://example.com").mock(return_value=httpx.Response(200, text="<html><title>Example</title></html>"))
        findings = await module.run("example.com", context={"investigation_id": "inv_test"})

    assert len(findings) == 1
    finding = findings[0]
    assert finding["status"] == FindingStatus.found.value
    assert finding["matched_identifier"] == "example.com"
    data = finding["data"]
    assert "93.184.216.34" in data["resolved_ips"]
    assert any(s == "api.example.com" for s in data["subdomains_sample"])
    assert any(s == "mail.example.com" for s in data["subdomains_sample"])


@pytest.mark.asyncio
async def test_domain_intelligence_invalid_target() -> None:
    """Verify that malformed or internal domains are ignored."""
    module = DomainIntelligenceModule()
    findings = await module.run("invalid", context={"investigation_id": "inv_test"})
    assert findings == []
