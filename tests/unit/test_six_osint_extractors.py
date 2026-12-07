"""Unit tests for Link-in-Bio, Phone Exposure Timeline, and 4 Domain OSINT modules + Graph edges."""

from __future__ import annotations

import json

import httpx
import pytest

from opentrace.core.correlation import build_edges, extract_entities
from opentrace.modules.phone.exposure_timeline import PhoneExposureTimelineModule
from opentrace.modules.registry import get_default_registry
from opentrace.modules.usernames.link_in_bio import UsernameLinkInBioExtractorModule
from opentrace.modules.web.domain_osint_pack import (
    WebCertSanClusterModule,
    WebDisclosureFilesModule,
    WebRdapTransferTimelineModule,
    WebVerifiedIdentityTagsModule,
)


@pytest.mark.asyncio
async def test_link_in_bio_extractor_and_graph_edges(monkeypatch: pytest.MonkeyPatch) -> None:
    async def _noop(_u: str) -> None:
        return None

    monkeypatch.setattr("opentrace.modules.usernames.link_in_bio.validate_safe_url_async", _noop)

    def _handler(req: httpx.Request) -> httpx.Response:
        if "linktr.ee/alice" in str(req.url):
            return httpx.Response(
                200,
                text=(
                    '<a href="https://github.com/alice_dev">GitHub</a>'
                    '<a href="https://twitter.com/alice_sec">X</a>'
                    '<a href="mailto:alice@proton.me">Email</a>'
                ),
            )
        return httpx.Response(404)

    mod = UsernameLinkInBioExtractorModule()
    findings = await mod.run("alice", {"link_in_bio_transport": httpx.MockTransport(_handler)})
    assert findings[0]["status"] == "found"
    assert "alice@proton.me" in findings[0]["data"]["discovered_emails"]
    assert "https://github.com/alice_dev" in findings[0]["data"]["outbound_links"]

    entities = extract_entities(findings)
    edges = build_edges(entities, findings)
    rels = {e.relation for e in edges}
    assert "link_in_bio_email" in rels
    assert "link_in_bio_link" in rels


@pytest.mark.asyncio
async def test_phone_exposure_timeline_redacts_passwords_and_links_graph(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def _noop(_u: str) -> None:
        return None

    monkeypatch.setattr("opentrace.modules.phone.exposure_timeline.validate_safe_url_async", _noop)
    monkeypatch.setenv("LEAKCHECK_API_KEY", "lc-key")
    monkeypatch.setenv("DEHASHED_API_KEY", "dh-key")
    monkeypatch.setenv("DEHASHED_EMAIL", "osint@example.com")

    def _handler(req: httpx.Request) -> httpx.Response:
        u = str(req.url)
        if "psbdmp.ws" in u:
            return httpx.Response(200, json={"data": [{"id": "AbCd1234", "time": "2024-03-01"}]})
        if "leakcheck.io" in u:
            return httpx.Response(
                200,
                json={
                    "result": [
                        {
                            "source": {"name": "ShopLeak", "breach_date": "2025-01"},
                            "email": "bob@example.com",
                            "password": "DoNotLeakThisPassword!",
                            "fields": ["phone", "email"],
                        }
                    ]
                },
            )
        if "api.dehashed.com" in u:
            return httpx.Response(
                200,
                json={
                    "entries": [
                        {
                            "database_name": "CorpBreach",
                            "obtained_from": "2023-05",
                            "name": "Bob Analyst",
                            "email": "bob@example.com",
                            "password": "AnotherRawPassword99",
                        }
                    ]
                },
            )
        return httpx.Response(404)

    mod = PhoneExposureTimelineModule()
    findings = await mod.run(
        "+201012345678",
        {"phone_timeline_transport": httpx.MockTransport(_handler)},
    )
    assert findings[0]["status"] == "found"
    assert findings[0]["data"]["event_count"] == 3
    assert "bob@example.com" in findings[0]["data"]["linked_emails"]
    assert "Bob Analyst" in findings[0]["data"]["linked_names"]
    dumped = json.dumps(findings)
    assert "DoNotLeakThisPassword!" not in dumped
    assert "AnotherRawPassword99" not in dumped

    entities = extract_entities(findings)
    edges = build_edges(entities, findings)
    rels = {e.relation for e in edges}
    assert "co_exposed_email" in rels
    assert "co_exposed_name" in rels


@pytest.mark.asyncio
async def test_four_domain_osint_modules_and_graph_edges(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def _noop(_u: str) -> None:
        return None

    monkeypatch.setattr("opentrace.modules.web.domain_osint_pack.validate_safe_url_async", _noop)

    # 1. Disclosure files
    def _disc_handler(req: httpx.Request) -> httpx.Response:
        u = str(req.url)
        if u.endswith("/humans.txt"):
            return httpx.Response(200, text="Developer: Alice Dev\nTwitter: @alicedev\n")
        if u.endswith("/ads.txt"):
            return httpx.Response(
                200, text="google.com, pub-1234567890123456, DIRECT, f08c47fec0942fa0\n"
            )
        if u.endswith("/security.txt"):
            return httpx.Response(
                200,
                text="Contact: mailto:sec@acme.test\nEncryption: https://acme.test/pgp.asc\n",
            )
        return httpx.Response(404)

    disc = await WebDisclosureFilesModule().run(
        "acme.test", {"disclosure_transport": httpx.MockTransport(_disc_handler)}
    )
    assert len(disc[0]["data"]["files_found"]) == 3
    assert "Alice Dev" in disc[0]["data"]["humans_authors"]
    assert disc[0]["data"]["ad_publishers"][0]["publisher_id"] == "pub-1234567890123456"
    assert "https://acme.test/pgp.asc" in disc[0]["data"]["pgp_urls"]

    # 2. Certificate SAN Cluster
    def _san_handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json=[
                {
                    "issuer_name": "Let's Encrypt R3",
                    "name_value": "acme.test\napi.acme.test\nsister-brand.org\npartner-site.net",
                }
            ],
        )

    san = await WebCertSanClusterModule().run(
        "acme.test", {"cert_san_transport": httpx.MockTransport(_san_handler)}
    )
    assert "sister-brand.org" in san[0]["data"]["co_hosted_external_domains"]
    san_entities = extract_entities(san)
    san_edges = build_edges(san_entities, san)
    assert any(e.relation == "shared_tls_certificate" for e in san_edges)

    # 3. RDAP Transfer Timeline
    def _rdap_handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "status": ["client transfer prohibited"],
                "nameservers": [
                    {"ldhName": "NS1.CLOUDFLARE.COM"},
                    {"ldhName": "NS2.CLOUDFLARE.COM"},
                ],
                "events": [
                    {"eventAction": "registration", "eventDate": "2018-01-10T00:00:00Z"},
                    {"eventAction": "transfer", "eventDate": "2024-06-15T12:00:00Z"},
                    {"eventAction": "expiration", "eventDate": "2029-01-10T00:00:00Z"},
                ],
                "entities": [
                    {
                        "roles": ["registrar"],
                        "vcardArray": ["vcard", [["fn", {}, "text", "Cloudflare, Inc."]]],
                    }
                ],
            },
        )

    rdap = await WebRdapTransferTimelineModule().run(
        "acme.test", {"rdap_timeline_transport": httpx.MockTransport(_rdap_handler)}
    )
    assert rdap[0]["data"]["registrar"] == "Cloudflare, Inc."
    assert rdap[0]["data"]["transfer_recorded"] is True
    assert "ns1.cloudflare.com" in rdap[0]["data"]["nameservers"]

    # 4. Verified Identity Tags (rel=me, JSON-LD sameAs, mailto:, tel:)
    def _id_handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            text=(
                "<html><head>"
                '<link rel="me" href="https://mastodon.social/@acme" />'
                '<script type="application/ld+json">'
                '{"@type":"Organization","name":"Acme Corp","sameAs":["https://github.com/acme"],"email":"info@acme.test","telephone":"+15551234567"}'
                "</script></head>"
                '<body><a href="mailto:press@acme.test">Press</a><a href="tel:+15559876543">Call</a></body></html>'
            ),
        )

    id_res = await WebVerifiedIdentityTagsModule().run(
        "acme.test", {"identity_tags_transport": httpx.MockTransport(_id_handler)}
    )
    assert "https://mastodon.social/@acme" in id_res[0]["data"]["rel_me_links"]
    assert "https://github.com/acme" in id_res[0]["data"]["same_as_links"]
    assert "info@acme.test" in id_res[0]["data"]["emails"]
    assert "+15551234567" in id_res[0]["data"]["phones"]

    id_entities = extract_entities(id_res)
    id_edges = build_edges(id_entities, id_res)
    id_rels = {e.relation for e in id_edges}
    assert "verified_rel_me_identity" in id_rels
    assert "verified_site_email" in id_rels
    assert "verified_site_phone" in id_rels

    # Registry registration check
    reg = get_default_registry()
    for mid in (
        "username.link_in_bio_extractor",
        "phone.exposure_timeline",
        "web.disclosure_files_analyzer",
        "web.cert_san_cluster",
        "web.rdap_transfer_timeline",
        "web.verified_identity_tags",
    ):
        assert reg.get(mid) is not None
