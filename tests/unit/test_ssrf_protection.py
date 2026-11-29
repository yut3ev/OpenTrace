"""Unit tests for SEC-04: Anti-SSRF protection, redirect interception, and egress safety."""

from __future__ import annotations

import httpx
import pytest
import respx

from opentrace.api.schemas.common import TargetType
from opentrace.core.errors import ValidationError
from opentrace.core.ssrf import (
    create_safe_client,
    is_safe_target_host,
    validate_safe_url,
)
from opentrace.modules.base import BaseUsernameAdapter, ModuleMetadata


def test_sec_04_prohibited_hosts_and_ip_ranges() -> None:
    """Verify that loopback, private subnets, link-local, and cloud metadata hosts are blocked."""
    prohibited_hosts = [
        "localhost",
        "127.0.0.1",
        "127.0.1.1",
        "::1",
        "10.0.0.1",
        "10.254.0.1",
        "172.16.0.1",
        "172.31.255.255",
        "192.168.1.1",
        "192.168.0.254",
        "169.254.169.254",  # AWS / Cloud metadata
        "metadata.google.internal",
        "instance-data",
        "kubernetes.default",
        "service.local",
        "backend.internal",
    ]
    for host in prohibited_hosts:
        assert is_safe_target_host(host) is False, f"Host {host} should be blocked"


def test_sec_04_valid_public_hosts() -> None:
    """Verify that legitimate public domains and IPs are allowed."""
    allowed_hosts = [
        "github.com",
        "gitlab.com",
        "api.twitter.com",
        "8.8.8.8",
        "1.1.1.1",
    ]
    for host in allowed_hosts:
        assert is_safe_target_host(host) is True, f"Host {host} should be allowed"


def test_sec_04_prohibited_schemes() -> None:
    """Verify that non-http/https schemes are rejected."""
    prohibited_urls = [
        "file:///etc/passwd",
        "gopher://127.0.0.1:70",
        "ftp://ftp.example.com",
        "javascript:alert(1)",
    ]
    for u in prohibited_urls:
        with pytest.raises(ValidationError):
            validate_safe_url(u)


@pytest.mark.asyncio
@respx.mock
async def test_sec_04_redirect_to_loopback_intercepted() -> None:
    """Verify that HTTP 302 redirect to loopback is intercepted before making connection."""
    respx.get("https://public-service.com/lookup").mock(
        return_value=httpx.Response(302, headers={"Location": "http://127.0.0.1:8000/admin"})
    )
    respx.get("http://127.0.0.1:8000/admin").mock(
        return_value=httpx.Response(200, text="SECRET_INTERNAL_DATA")
    )

    async with create_safe_client(follow_redirects=True) as client:
        with pytest.raises(ValidationError) as exc_info:
            await client.get("https://public-service.com/lookup")
        assert "prohibited (SSRF protection)" in str(exc_info.value)


@pytest.mark.asyncio
@respx.mock
async def test_sec_04_redirect_to_cloud_metadata_intercepted() -> None:
    """Verify that HTTP 302 redirect to cloud metadata (169.254.169.254) is blocked."""
    respx.get("https://legit-api.org/bounce").mock(
        return_value=httpx.Response(
            302, headers={"Location": "http://169.254.169.254/latest/meta-data/"}
        )
    )
    respx.get("http://169.254.169.254/latest/meta-data/").mock(
        return_value=httpx.Response(200, text="iam_credentials")
    )

    async with create_safe_client(follow_redirects=True) as client:
        with pytest.raises(ValidationError) as exc_info:
            await client.get("https://legit-api.org/bounce")
        assert "prohibited (SSRF protection)" in str(exc_info.value)


@pytest.mark.asyncio
@respx.mock
async def test_sec_04_base_module_blocks_ssrf_cleanly() -> None:
    """Verify that BaseUsernameAdapter handles SSRF blocks cleanly without crashing."""

    class MockAdapter(BaseUsernameAdapter):
        url_pattern = "https://mock-osint-service.org/users/{username}"
        metadata = ModuleMetadata(
            id="test.mock_ssrf",
            name="Mock SSRF Adapter",
            version="1.0.0",
            supported_targets=[TargetType.username],
            source_name="Mock SSRF",
            source_url="https://mock-osint-service.org",
            description="Test adapter for SSRF",
        )

    # Remote service maliciously redirects to internal subnet
    respx.get("https://mock-osint-service.org/users/attacker").mock(
        return_value=httpx.Response(302, headers={"Location": "http://192.168.1.1/router-config"})
    )
    respx.get("http://192.168.1.1/router-config").mock(
        return_value=httpx.Response(200, text="config")
    )

    adapter = MockAdapter()
    findings = await adapter.run("attacker")
    assert len(findings) == 1
    f = findings[0]
    assert f["source_status"] == "blocked"
    assert f["data"].get("ssrf_blocked") is True
    assert "SSRF Blocked" in f["title"]
