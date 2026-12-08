"""Unit tests for the 12-module Email OSINT Expansion Pack."""

from __future__ import annotations

import httpx
import pytest
import respx

from opentrace.api.schemas.common import TargetType
from opentrace.modules.email.email_expansion_pack import (
    EmailBimiMtaStsModule,
    EmailGitLabUserModule,
    EmailHackerNewsMentionsModule,
    EmailLibravatarModule,
    EmailMailvelopeKeyserverModule,
    EmailNpmMaintainerModule,
    EmailOrcidResearcherModule,
    EmailProviderSaaSFingerprintModule,
    EmailUbuntuKeyserverModule,
    EmailWaybackDomainModule,
    EmailWebDorkPivotModule,
    get_email_expansion_modules,
)
from opentrace.modules.registry import get_default_registry


def test_email_expansion_pack_registered() -> None:
    pack = get_email_expansion_modules()
    assert len(pack) == 12

    reg = get_default_registry()
    email_mods = [m for m in reg.list_all() if TargetType.email in m.metadata.supported_targets]
    assert len(email_mods) >= 36
    reg_ids = {m.metadata.id for m in email_mods}
    for m in pack:
        assert m.metadata.id in reg_ids


@pytest.mark.asyncio
async def test_email_web_dork_pivots_offline() -> None:
    res = await EmailWebDorkPivotModule().run("alice@example.org", {"investigation_id": "inv-1"})
    assert len(res) == 1
    assert res[0]["status"] == "info"
    pivots = res[0]["data"]["pivot_urls"]
    assert "google_exact" in pivots
    assert "epieos_lookup" in pivots
    assert "alice%40example.org" in pivots["epieos_lookup"]


@pytest.mark.asyncio
@respx.mock
async def test_email_expansion_modules_mocked(monkeypatch: pytest.MonkeyPatch) -> None:
    async def _noop(_url: str) -> None:
        return None

    monkeypatch.setattr(
        "opentrace.modules.email.email_expansion_pack.validate_safe_url_async", _noop
    )

    # 1. Libravatar found
    respx.head(url__regex=r"https://seccdn\.libravatar\.org/avatar/.*").mock(
        return_value=httpx.Response(200)
    )
    lib_res = await EmailLibravatarModule().run("alice@example.org")
    assert lib_res[0]["status"] == "found"

    # 2. Ubuntu PGP Keyserver
    respx.get(url__regex=r"https://keyserver\.ubuntu\.com/pks/lookup.*").mock(
        return_value=httpx.Response(
            200,
            text="info:1:1\npub:ABCD1234EF567890:1:4096:1700000000::\nuid:Alice <alice@example.org>:1700000000::\n",
        )
    )
    ub_res = await EmailUbuntuKeyserverModule().run("alice@example.org")
    assert ub_res[0]["status"] == "found"
    assert ub_res[0]["data"]["fingerprint"] == "ABCD1234EF567890"

    # 3. Mailvelope
    respx.get(url__regex=r"https://keys\.mailvelope\.com/api/v1/key.*").mock(
        return_value=httpx.Response(200, json={"fingerprint": "FP998877", "keyId": "998877"})
    )
    mv_res = await EmailMailvelopeKeyserverModule().run("alice@example.org")
    assert mv_res[0]["status"] == "found"

    # 4. GitLab
    respx.get(url__regex=r"https://gitlab\.com/api/v4/users.*").mock(
        return_value=httpx.Response(
            200,
            json=[
                {
                    "id": 42,
                    "username": "alice_gl",
                    "name": "Alice",
                    "web_url": "https://gitlab.com/alice_gl",
                }
            ],
        )
    )
    gl_res = await EmailGitLabUserModule().run("alice@example.org")
    assert gl_res[0]["status"] == "found"
    assert gl_res[0]["data"]["username"] == "alice_gl"

    # 5. npm
    respx.get(url__regex=r"https://registry\.npmjs\.org/-/v1/search.*").mock(
        return_value=httpx.Response(
            200,
            json={
                "objects": [
                    {
                        "package": {
                            "name": "alice-utils",
                            "maintainers": [
                                {"username": "alice_npm", "email": "alice@example.org"}
                            ],
                        }
                    }
                ]
            },
        )
    )
    npm_res = await EmailNpmMaintainerModule().run("alice@example.org")
    assert npm_res[0]["status"] == "found"
    assert "alice-utils" in npm_res[0]["data"]["packages"]

    # 6. ORCID
    respx.get(url__regex=r"https://pub\.orcid\.org/v3\.0/expanded-search/.*").mock(
        return_value=httpx.Response(
            200,
            json={
                "expanded-result": [
                    {
                        "orcid-id": "0000-0002-1234-5678",
                        "given-names": "Alice",
                        "family-names": "Researcher",
                        "institution-name": ["MIT"],
                    }
                ]
            },
        )
    )
    orcid_res = await EmailOrcidResearcherModule().run("alice@example.org")
    assert orcid_res[0]["status"] == "found"
    assert orcid_res[0]["data"]["orcid_id"] == "0000-0002-1234-5678"

    # 7. Hacker News
    respx.get(url__regex=r"https://hn\.algolia\.com/api/v1/search.*").mock(
        return_value=httpx.Response(
            200, json={"hits": [{"objectID": "12345", "author": "alice_hn"}]}
        )
    )
    hn_res = await EmailHackerNewsMentionsModule().run("alice@example.org")
    assert hn_res[0]["status"] == "found"
    assert "alice_hn" in hn_res[0]["data"]["hn_authors"]

    # 8. Wayback (skips freemail, hits custom domain)
    respx.get(url__regex=r"https://web\.archive\.org/cdx/search/cdx.*").mock(
        return_value=httpx.Response(
            200,
            json=[
                ["timestamp", "original", "statuscode"],
                ["20180512000000", "https://example.org/", "200"],
            ],
        )
    )
    wb_res = await EmailWaybackDomainModule().run("alice@example.org")
    assert wb_res[0]["status"] == "found"

    # 9. DNS SaaS Stack & BIMI
    respx.get(url__regex=r"https://cloudflare-dns\.com/dns-query.*type=MX").mock(
        return_value=httpx.Response(200, json={"Answer": [{"data": "10 aspmx.l.google.com."}]})
    )
    respx.get(url__regex=r"https://cloudflare-dns\.com/dns-query.*type=TXT").mock(
        return_value=httpx.Response(
            200,
            json={
                "Answer": [
                    {"data": '"google-site-verification=abc"'},
                    {"data": '"slack-domain-verification=xyz"'},
                    {"data": '"v=BIMI1; l=https://example.org/logo.svg"'},
                    {"data": '"v=STSv1; id=2026"'},
                ]
            },
        )
    )
    saas_res = await EmailProviderSaaSFingerprintModule().run("alice@example.org")
    assert saas_res[0]["data"]["mail_provider"] == "Google Workspace / Gmail"
    assert "Slack Enterprise" in saas_res[0]["data"]["saas_stack"]

    bimi_res = await EmailBimiMtaStsModule().run("alice@example.org")
    assert bimi_res[0]["status"] == "info"
    assert bimi_res[0]["data"]["bimi_logo_url"] == "https://example.org/logo.svg"
