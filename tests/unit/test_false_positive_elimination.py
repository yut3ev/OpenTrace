"""Unit tests for false positive elimination, identity resolution, and profile verification."""

from __future__ import annotations

import pytest

from opentrace.api.schemas.common import FindingStatus, TargetType
from opentrace.core.adapter_contract import AdapterOutputContract
from opentrace.core.correlation import (
    extract_entities,
    is_genuine_account_finding,
)
from opentrace.core.html_extractor import (
    is_captcha_or_bot_challenge,
    is_generic_landing_or_login,
    is_platform_boilerplate_bio,
)
from opentrace.core.profile_enricher import ProfileEnricher


def test_infrastructure_and_syntax_not_classified_as_genuine_accounts():
    """Verify that RFC syntax, DNS, RDAP, and certificate findings are rejected as genuine accounts."""
    rfc_finding = {
        "id": "f1",
        "module_id": "email.syntax",
        "target_type": "email",
        "source_name": "RFC 5321/5322 Standards",
        "status": "info",
        "finding_type": "syntax",
        "data": {"domain": "gmail.com", "local_part": "hessenly"},
    }
    assert not is_genuine_account_finding(rfc_finding)

    dns_finding = {
        "id": "f2",
        "module_id": "email.dns",
        "target_type": "email",
        "source_name": "DNS MX Lookup",
        "status": "info",
        "finding_type": "infrastructure_record",
        "data": {"domain": "gmail.com", "mx_records": ["gmail-smtp-in.l.google.com"]},
    }
    assert not is_genuine_account_finding(dns_finding)

    rdap_finding = {
        "id": "f3",
        "module_id": "email.rdap_domain",
        "target_type": "email",
        "source_name": "ICANN / RIPE RDAP Gateway",
        "status": "found",
        "finding_type": "infrastructure_record",
        "data": {"domain": "gmail.com", "handle": "4667231_DOMAIN_COM-VRSN"},
    }
    assert not is_genuine_account_finding(rdap_finding)

    crt_finding = {
        "id": "f4",
        "module_id": "email.cert_transparency",
        "target_type": "email",
        "source_name": "crt.sh CT Log",
        "status": "found",
        "finding_type": "infrastructure_record",
        "data": {"domain": "gmail.com", "total_certificates": 150},
    }
    assert not is_genuine_account_finding(crt_finding)


def test_rdap_handle_not_extracted_as_username_or_profile():
    """Verify that 4667231_domain_com-vrsn or similar registrar IDs are NEVER extracted as usernames."""
    findings = [
        {
            "id": "f-rdap",
            "module_id": "email.rdap_domain",
            "target_type": "email",
            "matched_identifier": "hessenly@gmail.com",
            "source_name": "ICANN / RIPE RDAP Gateway",
            "status": "found",
            "finding_type": "infrastructure_record",
            "data": {
                "domain": "gmail.com",
                "handle": "4667231_DOMAIN_COM-VRSN",
            },
        },
        {
            "id": "f-dns",
            "module_id": "email.dns",
            "target_type": "email",
            "matched_identifier": "hessenly@gmail.com",
            "source_name": "DNS MX",
            "status": "info",
            "finding_type": "infrastructure_record",
            "data": {
                "domain": "gmail.com",
                "mx_records": [{"exchange": "gmail-smtp-in.l.google.com"}],
            },
        },
    ]

    entities = extract_entities(findings)
    username_entities = [e for e in entities if e.type == "username"]
    profile_entities = [e for e in entities if e.type == "profile_url"]

    # No username or profile entities must be created from domain registrar handles or DNS
    assert len(username_entities) == 0
    assert len(profile_entities) == 0
    assert not any("4667231" in e.value.lower() for e in entities)


def test_adapter_contract_rejects_infrastructure_for_unified_profile():
    """Verify AdapterOutputContract.from_legacy_finding returns None for infrastructure findings."""
    rdap_finding = {
        "id": "f3",
        "investigation_id": "inv-123",
        "module_id": "email.rdap_domain",
        "target_type": "email",
        "source_name": "ICANN / RIPE RDAP Gateway",
        "status": "found",
        "finding_type": "infrastructure_record",
        "observed_at": "2026-11-30T00:00:00Z",
        "data": {"domain": "gmail.com", "handle": "4667231_DOMAIN_COM-VRSN"},
    }
    profile = AdapterOutputContract.from_legacy_finding(rdap_finding)
    assert profile is None

    rfc_finding = {
        "id": "f1",
        "investigation_id": "inv-123",
        "module_id": "email.syntax",
        "target_type": "email",
        "source_name": "RFC 5321/5322 Standards",
        "status": "info",
        "finding_type": "syntax",
        "observed_at": "2026-11-30T00:00:00Z",
        "data": {"domain": "gmail.com"},
    }
    assert AdapterOutputContract.from_legacy_finding(rfc_finding) is None


def test_profile_enricher_isolates_accounts_from_infrastructure():
    """Verify ProfileEnricher does not add infrastructure records to accounts list."""
    findings = [
        {
            "id": "f-syntax",
            "module_id": "email.syntax",
            "target_type": "email",
            "source_name": "RFC 5321/5322 Standards",
            "status": "info",
            "finding_type": "syntax",
            "data": {},
        },
        {
            "id": "f-rdap",
            "module_id": "email.rdap_domain",
            "target_type": "email",
            "source_name": "ICANN / RIPE RDAP Gateway",
            "status": "found",
            "finding_type": "infrastructure_record",
            "data": {"handle": "4667231_DOMAIN_COM-VRSN"},
        },
        {
            "id": "f-github",
            "module_id": "username.github",
            "target_type": "username",
            "source_name": "GitHub",
            "status": "found",
            "finding_type": "verified_account",
            "profile_url": "https://github.com/hessenly",
            "data": {
                "username": "hessenly",
                "display_name": "Hessen Ly",
                "bio": "Open source developer and security researcher",
                "avatar_url": "https://avatars.githubusercontent.com/u/12345",
            },
        },
    ]

    enricher = ProfileEnricher()
    profile = enricher.enrich(
        target_query="hessenly", target_type=TargetType.username, findings=findings
    )

    # Accounts array should ONLY have the genuine GitHub account
    assert len(profile.accounts) == 1
    assert profile.accounts[0].platform == "GitHub"
    assert profile.accounts[0].username == "hessenly"
    assert profile.accounts[0].profile_url == "https://github.com/hessenly"
    assert profile.accounts[0].bio == "Open source developer and security researcher"


def test_generic_landing_page_detection():
    """Verify generic directory paths (/users, /explore, /login) are recognized as generic."""
    is_gen1, _ = is_generic_landing_or_login(
        "<html><title>Users</title></html>", "https://stackoverflow.com/users", "hessenly"
    )
    assert is_gen1
    is_gen2, _ = is_generic_landing_or_login(
        "<html><title>Log In</title></html>", "https://example.com/login", "user1"
    )
    assert is_gen2
    is_gen3, _ = is_generic_landing_or_login(
        "<html><title>Explore Profiles</title></html>", "https://example.com/explore", "user1"
    )
    assert is_gen3
    # Real profile URL should not be flagged as generic
    is_gen4, _ = is_generic_landing_or_login(
        "<html><title>hessenly (Hessen Ly)</title></html>",
        "https://stackoverflow.com/users/998877/hessenly",
        "hessenly",
    )
    assert not is_gen4


def test_captcha_and_bot_challenge_detection():
    """Verify Cloudflare, Google reCAPTCHA, and other bot challenge pages are detected."""
    cf_challenge = """
    <html><head><title>Just a moment...</title></head>
    <body>
    <div class="cf-browser-verification">Checking your browser before accessing the website.</div>
    <div id="turnstile-wrapper"></div>
    </body></html>
    """
    is_cf1, _ = is_captcha_or_bot_challenge(cf_challenge, 403)
    assert is_cf1
    is_cf2, _ = is_captcha_or_bot_challenge(cf_challenge, 200)
    assert is_cf2

    recaptcha_html = """
    <html><body><form><div class="g-recaptcha" data-sitekey="xyz"></div></form></body></html>
    """
    is_rc, _ = is_captcha_or_bot_challenge(recaptcha_html, 200)
    assert is_rc

    # Normal profile HTML must not be flagged
    normal_html = (
        "<html><head><title>John Doe - Developer</title></head><body><h1>Welcome</h1></body></html>"
    )
    is_norm, _ = is_captcha_or_bot_challenge(normal_html, 200)
    assert not is_norm


def test_platform_boilerplate_bio_rejection():
    """Verify site-wide boilerplate descriptions are rejected from user biographies."""
    gfg_boilerplate = "A Computer Science portal for geeks. It contains well written, well thought and well explained computer science and programming articles."
    assert is_platform_boilerplate_bio(gfg_boilerplate, "GeeksforGeeks")

    so_boilerplate = (
        "Stack Overflow is a question and answer site for professional and enthusiast programmers."
    )
    assert is_platform_boilerplate_bio(so_boilerplate, "Stack Overflow")

    # Real user bio must not be rejected
    real_bio = "Software engineer specialized in Python and cloud infrastructure."
    assert not is_platform_boilerplate_bio(real_bio, "GitHub")
    assert not is_platform_boilerplate_bio(real_bio, "GeeksforGeeks")


@pytest.mark.asyncio
async def test_stackoverflow_module_exact_match_requirement():
    """Verify StackExchange module requires exact match and rejects generic directory fallback."""
    from unittest.mock import AsyncMock, MagicMock, patch

    from opentrace.modules.usernames.extended_dev import StackExchangeUsernameModule

    mod = StackExchangeUsernameModule()

    # Mock response where items list is empty (no exact match found)
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = {"items": []}
    mock_resp.text = '{"items": []}'

    with patch("httpx.AsyncClient.get", new_callable=AsyncMock, return_value=mock_resp):
        res = await mod.run("nonexistent_user_12345", context={"investigation_id": "inv-test"})
        assert len(res) == 1
        # Must be not_found, NOT found with https://stackoverflow.com/users
        assert res[0]["status"] == FindingStatus.not_found.value
        assert res[0].get("profile_url") is None or res[0].get("profile_url") == ""
