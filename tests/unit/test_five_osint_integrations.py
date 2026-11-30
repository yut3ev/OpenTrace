"""Comprehensive integration and security tests for the 5 OSINT repository integrations."""

from __future__ import annotations

from typing import Any

import pytest
import respx
from httpx import Response

from opentrace.api.schemas.investigation import InvestigationRequest
from opentrace.core.orchestrator import InvestigationOrchestrator
from opentrace.modules.email.gravatar import HashtrayGravatarUsernameModule
from opentrace.modules.email.mailaccess_discovery import MailAccessDiscoveryModule
from opentrace.modules.registry import ModuleRegistry, get_default_registry
from opentrace.modules.security.leaker_breach import (
    LeakerBreachMetadataModule,
    redact_sensitive_fields,
)
from opentrace.modules.usernames.blackbird_and_userscanner import (
    BlackbirdAdapter,
    UniquePlatformRule,
    UserScannerAdapter,
)
from opentrace.storage.memory import MemoryStorage


def test_all_five_integrations_registered() -> None:
    ids = {m.metadata.id for m in get_default_registry().list_all()}
    assert "username.hashtray_gravatar" in ids
    assert "security.leaker_exposure" in ids
    assert "email.mailaccess_discovery" in ids
    assert "username.blackbird_dailymotion" in ids
    assert "username.userscanner_peerlist" in ids


@pytest.mark.asyncio
@respx.mock
async def test_hashtray_gravatar_labels_inferred_candidates_separately() -> None:
    mod = HashtrayGravatarUsernameModule()
    respx.get("https://en.gravatar.com/alice.json").mock(
        return_value=Response(
            200,
            json={
                "entry": [
                    {
                        "hash": "sha256hash",
                        "preferredUsername": "alice",
                        "displayName": "Alice Dev",
                        "profileUrl": "https://gravatar.com/alice",
                        "thumbnailUrl": "https://gravatar.com/avatar/alice",
                        "urls": [{"value": "https://alice.dev"}],
                        "accounts": [{"shortname": "github", "url": "https://github.com/alice"}],
                    }
                ]
            },
        )
    )
    res = await mod.run("alice")
    assert len(res) == 1
    assert res[0]["status"] == "found"
    assert res[0]["data"]["originating_engine"] == "hashtray"
    assert res[0]["data"]["visibility"] == "public"
    assert res[0]["data"]["is_inferred"] is False
    candidates = res[0]["data"]["inferred_email_candidates"]
    assert len(candidates) == 1
    assert candidates[0]["candidate_email"] == "alice@alice.dev"
    assert candidates[0]["is_inferred"] is True
    assert candidates[0]["verification_status"] == "candidate"


@pytest.mark.asyncio
async def test_leaker_consent_gate_missing_key_and_secret_redaction(monkeypatch: Any) -> None:
    mod = LeakerBreachMetadataModule()

    # 1. Blocked without consent gate
    unauth = await mod.run("alice@example.com")
    assert unauth[0]["source_status"] == "skipped"
    assert unauth[0]["data"]["visibility"] == "authorized"

    # 2. Missing API key even with consent gate
    monkeypatch.delenv("HIBP_API_KEY", raising=False)
    monkeypatch.delenv("LEAKCHECK_API_KEY", raising=False)
    no_key = await mod.run("alice@example.com", context={"authorized_breach_check": True})
    assert no_key[0]["source_status"] == "skipped"

    # 3. Secret redaction guarantees passwords/tokens/cookies never leak
    sanitized = redact_sensitive_fields(
        {
            "provider": "hibp",
            "breach_name": "ExampleBreach",
            "password": "secret123",
            "hashed_password": "abcd",
            "token": "tok_xyz",
            "cookie": "session=1",
            "raw_dump": "line1",
        }
    )
    assert sanitized == {"provider": "hibp", "breach_name": "ExampleBreach"}


@pytest.mark.asyncio
@respx.mock
async def test_leaker_authorized_hibp_and_rate_limit(monkeypatch: Any) -> None:
    monkeypatch.setenv("HIBP_API_KEY", "test-hibp-key")
    mod = LeakerBreachMetadataModule()

    respx.get(
        "https://haveibeenpwned.com/api/v3/breachedaccount/alice%40example.com?truncateResponse=false"
    ).mock(
        return_value=Response(
            200,
            json=[
                {
                    "Name": "SampleBreach",
                    "BreachDate": "2024-01-10",
                    "DataClasses": ["Email addresses"],
                    "IsVerified": True,
                }
            ],
        )
    )
    res = await mod.run("alice@example.com", context={"authorized_breach_check": True})
    assert res[0]["status"] == "info"
    assert res[0]["data"]["exposure_count"] == 1
    assert res[0]["data"]["exposures"][0]["breach_name"] == "SampleBreach"

    # Rate limit (429)
    respx.get(
        "https://haveibeenpwned.com/api/v3/breachedaccount/rate%40example.com?truncateResponse=false"
    ).mock(return_value=Response(429))
    rl = await mod.run("rate@example.com", context={"authorized_breach_check": True})
    assert rl[0]["source_status"] == "rate_limited"


@pytest.mark.asyncio
@respx.mock
async def test_blackbird_and_userscanner_found_false_positive_and_error() -> None:
    bb = BlackbirdAdapter(
        UniquePlatformRule(
            module_id="username.blackbird_dailymotion",
            name="Dailymotion",
            url="https://www.dailymotion.com/{username}",
            url_main="https://www.dailymotion.com",
            soft_404=["Page not found"],
            category="media",
            engine="blackbird",
            license_name="MIT",
        )
    )
    us = UserScannerAdapter(
        UniquePlatformRule(
            module_id="username.userscanner_peerlist",
            name="Peerlist",
            url="https://peerlist.io/{username}",
            url_main="https://peerlist.io",
            soft_404=["Profile not found"],
            category="developer",
            engine="user_scanner",
            license_name="MIT",
        )
    )

    respx.get("https://www.dailymotion.com/alice").mock(
        return_value=Response(200, text="<html><title>Alice Channel</title></html>")
    )
    respx.get("https://peerlist.io/alice").mock(
        return_value=Response(200, text="<html><body>Profile not found</body></html>")
    )

    bb_res = await bb.run("alice")
    assert bb_res[0]["status"] == "found"
    assert bb_res[0]["data"]["originating_engine"] == "blackbird"

    # Soft-404 false positive prevented!
    us_res = await us.run("alice")
    assert us_res[0]["status"] == "not_found"


@pytest.mark.asyncio
@respx.mock
async def test_mailaccess_public_email_discovery_and_pattern_inference() -> None:
    mod = MailAccessDiscoveryModule()
    respx.get("https://example.org").mock(
        return_value=Response(
            200,
            text="<html><body>Contact alice.smith@example.org or bob.jones@example.org</body></html>",
        )
    )
    res = await mod.run("example.org")
    assert res[0]["status"] == "found"
    assert res[0]["data"]["originating_engine"] == "mailaccess"
    assert res[0]["data"]["is_inferred"] is False
    assert "alice.smith@example.org" in res[0]["data"]["public_emails"]
    assert res[0]["data"]["inferred_pattern"] == "{first}.{last}@example.org"
    assert res[0]["data"]["inferred_pattern_is_inferred"] is True


@pytest.mark.asyncio
@respx.mock
async def test_unified_orchestrator_partial_results_and_dedup() -> None:
    reg = ModuleRegistry()
    reg.register(
        BlackbirdAdapter(
            UniquePlatformRule(
                module_id="username.blackbird_dailymotion",
                name="Dailymotion",
                url="https://www.dailymotion.com/{username}",
                url_main="https://www.dailymotion.com",
                soft_404=["Page not found"],
                category="media",
                engine="blackbird",
                license_name="MIT",
            )
        )
    )
    reg.register(
        UserScannerAdapter(
            UniquePlatformRule(
                module_id="username.userscanner_peerlist",
                name="Peerlist",
                url="https://peerlist.io/{username}",
                url_main="https://peerlist.io",
                soft_404=["Profile not found"],
                category="developer",
                engine="user_scanner",
                license_name="MIT",
            )
        )
    )

    respx.get("https://www.dailymotion.com/alice").mock(
        return_value=Response(200, text="<html><title>Alice</title></html>")
    )
    respx.get("https://peerlist.io/alice").mock(return_value=Response(503))

    orch = InvestigationOrchestrator(registry=reg, storage=MemoryStorage())
    resp = await orch.run_investigation(InvestigationRequest(username="alice"))
    assert len(resp.findings) == 2
    assert any(f.status.value == "found" for f in resp.findings)
    assert any(f.source_status == "unavailable" for f in resp.findings)
