"""Unit tests for the 12-feature OSINT expansion across Username, Name, Phone, Domain, and Email."""

from __future__ import annotations

import io
import zipfile

import httpx
import pytest
from fastapi.testclient import TestClient

from opentrace.api.app import app
from opentrace.core.correlation import build_edges, extract_entities
from opentrace.core.email_forensics import (
    analyze_email_alias_and_relay,
    compute_wkd_hash,
    generate_corporate_email_patterns,
    parse_email_headers,
)
from opentrace.core.name_intel import (
    disambiguate_person_findings,
    generate_name_variants,
    metaphone_key,
    soundex,
)
from opentrace.core.username_intel import analyze_handle_age_and_squatting
from opentrace.modules.email.email_osint_pack import (
    EmailAliasRelayDetectorModule,
    EmailCorporatePatternModule,
    EmailGravatarWkdPgpModule,
)
from opentrace.modules.phone.phone_osint_pack import (
    PhoneHlrPortingIntelModule,
    PhoneMultiFormatDorkPivotModule,
    PhonePublicPaymentHintsModule,
)
from opentrace.modules.registry import get_default_registry
from opentrace.modules.usernames.social_forum_modules import (
    UsernameForumArchivePivotModule,
    UsernameSocialGraphModule,
)
from opentrace.modules.web.document_metadata import (
    WebDocumentMetadataCrawlerModule,
    extract_docx_metadata,
    extract_pdf_metadata,
)


def _make_sample_docx() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(
            "docProps/core.xml",
            """<?xml version="1.0" encoding="UTF-8"?>
            <cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties"
                               xmlns:dc="http://purl.org/dc/elements/1.1/">
                <dc:creator>Mohamed Salah</dc:creator>
                <cp:lastModifiedBy>admin_ops</cp:lastModifiedBy>
                <dc:title>Q4 Report</dc:title>
            </cp:coreProperties>""",
        )
        zf.writestr(
            "docProps/app.xml",
            """<?xml version="1.0" encoding="UTF-8"?>
            <Properties><Application>Microsoft Office Word</Application></Properties>""",
        )
    return buf.getvalue()


@pytest.mark.asyncio
async def test_username_social_graph_forum_and_age_detector(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def _noop(_u: str) -> None:
        return None

    monkeypatch.setattr(
        "opentrace.modules.usernames.social_forum_modules.validate_safe_url_async",
        _noop,
    )

    def _social_handler(req: httpx.Request) -> httpx.Response:
        u = str(req.url)
        if "/following" in u:
            return httpx.Response(200, json=[{"login": "ally_dev"}, {"login": "bob_sec"}])
        if "/followers" in u:
            return httpx.Response(200, json=[{"login": "ally_dev"}])
        if "/events/public" in u:
            return httpx.Response(200, json=[{"repo": {"name": "ally_dev/osint-kit"}}])
        if "public.api.bsky.app" in u:
            return httpx.Response(200, json={"follows": [{"handle": "ally_dev.bsky.social"}]})
        if "reddit.com" in u:
            return httpx.Response(
                200, json={"data": {"children": [{"data": {"subreddit": "OSINT"}}]}}
            )
        return httpx.Response(404)

    sg = UsernameSocialGraphModule()
    sg_res = await sg.run(
        "targetuser", {"social_graph_transport": httpx.MockTransport(_social_handler)}
    )
    assert sg_res[0]["status"] == "found"
    assert sg_res[0]["data"]["close_circle"][0]["handle"] == "ally_dev"

    def _forum_handler(req: httpx.Request) -> httpx.Response:
        u = str(req.url)
        if "disqus.com" in u:
            return httpx.Response(200, text="<html><body>Disqus profile targetuser</body></html>")
        if "stackexchange.com" in u:
            return httpx.Response(
                200,
                json={
                    "items": [
                        {"display_name": "targetuser", "reputation": 4200, "link": "https://so/1"}
                    ]
                },
            )
        if "web.archive.org" in u:
            return httpx.Response(
                200,
                json=[
                    ["timestamp", "original", "statuscode"],
                    ["20200501120000", "https://github.com/targetuser", "200"],
                ],
            )
        return httpx.Response(404)

    fp = UsernameForumArchivePivotModule()
    fp_res = await fp.run(
        "targetuser", {"forum_pivot_transport": httpx.MockTransport(_forum_handler)}
    )
    assert fp_res[0]["data"]["disqus_found"] is True
    assert len(fp_res[0]["data"]["wayback_snapshots"]) == 1

    # Handle Age & Squatting Detector
    age = analyze_handle_age_and_squatting(
        [
            {
                "status": "found",
                "source_name": "GitHub",
                "data": {"created_at": "2014-03-10T00:00:00Z"},
            },
            {
                "status": "found",
                "source_name": "TikTok",
                "data": {"created_at": "2026-10-01T00:00:00Z"},
            },
        ]
    )
    assert age["earliest_platform"] == "GitHub"
    assert age["adoption_span_years"] > 10
    assert len(age["squatting_alerts"]) == 1


def test_name_transliteration_phonetics_and_disambiguation() -> None:
    assert soundex("Robert") == "R163"
    assert metaphone_key("Mohammed") == metaphone_key("Mohamed")

    ar = generate_name_variants("محمد يوسف")
    assert ar["has_arabic"] is True
    assert any("Mohamed" in v or "Mohammed" in v for v in ar["variants"])
    assert len(ar["soundex"]) == 2

    clusters = disambiguate_person_findings(
        [
            {
                "id": "1",
                "status": "found",
                "source_name": "GitHub",
                "data": {
                    "location": "Cairo",
                    "company": "AcmeSec",
                    "bio": "Rust security engineer",
                },
            },
            {
                "id": "2",
                "status": "found",
                "source_name": "LinkedIn",
                "data": {"location": "Cairo", "company": "AcmeSec", "bio": "Security engineer"},
            },
            {
                "id": "3",
                "status": "found",
                "source_name": "PubMed",
                "data": {
                    "location": "London",
                    "company": "NHS",
                    "bio": "Cardiology surgeon researcher",
                },
            },
        ]
    )
    assert clusters["distinct_person_clusters"] == 2
    assert clusters["clusters"][0]["member_count"] == 2


@pytest.mark.asyncio
async def test_phone_osint_pack(monkeypatch: pytest.MonkeyPatch) -> None:
    async def _noop(_u: str) -> None:
        return None

    monkeypatch.setattr("opentrace.modules.phone.phone_osint_pack.validate_safe_url_async", _noop)
    monkeypatch.setenv("VONAGE_API_KEY", "vk")
    monkeypatch.setenv("VONAGE_API_SECRET", "vs")
    monkeypatch.delenv("TWILIO_ACCOUNT_SID", raising=False)

    def _handler(req: httpx.Request) -> httpx.Response:
        if "api.nexmo.com" in str(req.url):
            return httpx.Response(
                200,
                json={
                    "status": 0,
                    "ported": "ported",
                    "reachable": "reachable",
                    "current_carrier": {"name": "Vodafone"},
                    "original_carrier": {"name": "Orange"},
                },
            )
        return httpx.Response(404)

    hlr = PhoneHlrPortingIntelModule()
    res = await hlr.run("+201012345678", {"phone_hlr_transport": httpx.MockTransport(_handler)})
    assert res[0]["status"] == "found"
    assert res[0]["data"]["ported"] is True
    assert res[0]["data"]["current_carrier"] == "Vodafone"

    dorks = await PhoneMultiFormatDorkPivotModule().run("+201012345678")
    assert len(dorks[0]["data"]["formats"]) >= 4
    assert "google_exact_all_formats" in dorks[0]["data"]["dork_links"]

    pay = await PhonePublicPaymentHintsModule().run("+201012345678")
    assert "whatsapp_business_link" in pay[0]["data"]["payment_and_contact_links"]


@pytest.mark.asyncio
async def test_domain_document_metadata_crawler(monkeypatch: pytest.MonkeyPatch) -> None:
    async def _noop(_u: str) -> None:
        return None

    monkeypatch.setattr("opentrace.modules.web.document_metadata.validate_safe_url_async", _noop)

    docx_bytes = _make_sample_docx()
    pdf_bytes = b"%PDF-1.4\n/Author (Jane Analyst) /Creator (LibreOffice) /Title (C:\\Users\\jdoe\\report.pdf)\n%%EOF"

    assert "Mohamed Salah" in extract_docx_metadata(docx_bytes)["authors"]
    pdf_meta = extract_pdf_metadata(pdf_bytes)
    assert "Jane Analyst" in pdf_meta["authors"]
    assert "jdoe" in pdf_meta["system_usernames"]

    def _handler(req: httpx.Request) -> httpx.Response:
        u = str(req.url)
        if u.endswith("/"):
            return httpx.Response(
                200, text='<a href="/docs/q4.docx">Q4</a><a href="/docs/brief.pdf">Brief</a>'
            )
        if u.endswith("/q4.docx"):
            return httpx.Response(200, content=docx_bytes)
        if u.endswith("/brief.pdf"):
            return httpx.Response(200, content=pdf_bytes)
        return httpx.Response(404)

    mod = WebDocumentMetadataCrawlerModule()
    res = await mod.run("acme.test", {"doc_crawler_transport": httpx.MockTransport(_handler)})
    assert res[0]["status"] == "found"
    assert res[0]["data"]["inspected_count"] == 2
    assert "Mohamed Salah" in res[0]["data"]["authors"]
    assert "jdoe" in res[0]["data"]["system_usernames"]


@pytest.mark.asyncio
async def test_email_osint_pack_forensics_and_graph(monkeypatch: pytest.MonkeyPatch) -> None:
    async def _noop(_u: str) -> None:
        return None

    monkeypatch.setattr("opentrace.modules.email.email_osint_pack.validate_safe_url_async", _noop)

    # 1. Alias, Gmail dot-trick & Relay
    alias_info = analyze_email_alias_and_relay("J.o.h.n.Doe+work@googlemail.com")
    assert alias_info["canonical_email"] == "johndoe@gmail.com"
    assert alias_info["dot_trick_detected"] is True
    assert alias_info["plus_tag"] == "work"

    relay_info = analyze_email_alias_and_relay("abc123@duck.com")
    assert relay_info["is_privacy_relay"] is True
    assert relay_info["relay_provider"] == "DuckDuckGo Email Protection"

    alias_findings = await EmailAliasRelayDetectorModule().run("j.o.h.n+news@gmail.com")
    entities = extract_entities(alias_findings)
    edges = build_edges(entities, alias_findings)
    assert any(e.relation == "canonical_email_alias" for e in edges)

    # 2. Corporate patterns & DNS posture
    corp_res = await EmailCorporatePatternModule().run(
        "alice@acme.io",
        {
            "dns_mock": {
                "mx": ["aspmx.l.google.com"],
                "bimi": ["v=BIMI1; l=https://acme.io/logo.svg"],
                "mta_sts": ["v=STSv1; id=20250101"],
                "dmarc": ["v=DMARC1; p=reject"],
            }
        },
    )
    assert corp_res[0]["data"]["mail_provider"] == "Google Workspace"
    assert corp_res[0]["data"]["has_bimi"] is True
    assert corp_res[0]["data"]["has_mta_sts"] is True
    assert len(generate_corporate_email_patterns("acme.io", full_name="Alice Smith")) >= 6

    # 3. Gravatar JSON + WKD + OpenPGP
    assert len(compute_wkd_hash("alice")) == 32

    def _pivot_handler(req: httpx.Request) -> httpx.Response:
        u = str(req.url)
        if "en.gravatar.com" in u:
            return httpx.Response(
                200,
                json={
                    "entry": [
                        {
                            "displayName": "Alice Smith",
                            "preferredUsername": "alicesmith",
                            "accounts": [
                                {
                                    "shortname": "github",
                                    "username": "alicesmith",
                                    "url": "https://github.com/alicesmith",
                                }
                            ],
                        }
                    ]
                },
            )
        if ".well-known/openpgpkey" in u:
            return httpx.Response(200, content=b"\x99\x01\x0d" + b"0" * 40)
        if "keys.openpgp.org" in u:
            return httpx.Response(
                200,
                text="-----BEGIN PGP PUBLIC KEY BLOCK-----\nABC\n-----END PGP PUBLIC KEY BLOCK-----",
            )
        return httpx.Response(404)

    piv = await EmailGravatarWkdPgpModule().run(
        "alice@acme.io",
        {"email_pivot_transport": httpx.MockTransport(_pivot_handler)},
    )
    assert piv[0]["data"]["wkd_found"] is True
    assert piv[0]["data"]["pgp_key_found"] is True
    assert len(piv[0]["data"]["linked_accounts"]) == 1

    # 4. Raw Email Header Forensics
    raw_hdr = (
        "Received: from mail.evil-relay.test (198.51.100.42) by mx.target.test; Mon, 07 Dec 2026 10:00:00 +0000\n"
        "From: CEO <ceo@acme.io>\n"
        "Return-Path: <bounce@spoofed.xyz>\n"
        "To: victim@acme.io\n"
        "Subject: Urgent Wire\n"
        "Authentication-Results: mx.target.test; spf=fail; dkim=fail; dmarc=fail\n"
    )
    parsed = parse_email_headers(raw_hdr)
    assert parsed["originating_ip"] == "198.51.100.42"
    assert parsed["alignment_risk"] == "high"
    assert parsed["authentication_results"]["spf"] == "fail"

    # Registry & API check
    reg = get_default_registry()
    for mid in (
        "username.social_graph",
        "username.forum_archive_pivot",
        "phone.hlr_porting_intel",
        "phone.multiformat_dork_pivot",
        "phone.public_payment_hints",
        "web.document_metadata_crawler",
        "email.alias_relay_detector",
        "email.corporate_pattern_catchall",
        "email.gravatar_wkd_pgp_pivot",
    ):
        assert reg.get(mid) is not None

    client = TestClient(app)
    assert (
        client.post("/api/v1/analytics/name-variants", json={"name": "محمد أحمد"}).status_code
        == 200
    )
    assert (
        client.post("/api/v1/analytics/email-headers", json={"raw_headers": raw_hdr}).status_code
        == 200
    )
    assert (
        client.post(
            "/api/v1/analytics/email-alias", json={"email": "a.b+tag@gmail.com"}
        ).status_code
        == 200
    )
