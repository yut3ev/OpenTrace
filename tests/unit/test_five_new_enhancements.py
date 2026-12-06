"""Comprehensive tests for Native Email Registration, Sanctions/Ransomware/Pastes, Passive DNS Origin-IP, 24x7 Behavioral Heatmap, and TLP PDF/Evidence ZIP Exports."""

from __future__ import annotations

import hashlib
import io
import json
import zipfile
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from opentrace.api.app import create_app
from opentrace.api.dependencies import get_storage
from opentrace.core.behavioral_analytics import (
    build_behavioral_analytics,
    cosine_similarity_24h,
    estimate_timezone_from_histogram,
)
from opentrace.modules.email.registration_engine import (
    EMAIL_REGISTRATION_ENGINE_ID,
    EmailRegistrationEngineModule,
    EmailServiceRule,
    load_email_services_catalog,
)
from opentrace.modules.registry import get_default_registry
from opentrace.modules.security.threat_leak_intel import (
    OpenSanctionsModule,
    PublicPasteLeakSearchModule,
    RansomwareLeaksModule,
)
from opentrace.modules.web.passive_dns_origin import (
    PassiveDnsOriginModule,
    extract_spf_providers_and_ips,
    is_cloudflare_or_cdn_ip,
)
from opentrace.reports.pdf_and_custody_zip import export_evidence_zip, export_pdf
from opentrace.storage.memory import MemoryStorage


def test_email_services_catalog_has_over_100_services_and_registered_engine() -> None:
    """Verify native catalog contains 100+ services and registers as a single engine."""
    services = load_email_services_catalog()
    assert len(services) >= 100
    names = {s.name for s in services}
    for required in (
        "Adobe",
        "Spotify",
        "WordPress.com",
        "Duolingo",
        "Trello / Atlassian",
        "LastPass",
    ):
        assert required in names

    reg = get_default_registry()
    ids = {m.metadata.id for m in reg.list_all()}
    assert EMAIL_REGISTRATION_ENGINE_ID in ids
    assert "security.opensanctions" in ids
    assert "security.ransomware_leaks" in ids
    assert "security.paste_leak_search" in ids
    assert "web.passive_dns_origin" in ids


@pytest.mark.asyncio
async def test_email_registration_engine_classifications() -> None:
    """Verify registered, unregistered, rate_limited, captcha_blocked, and unavailable classification."""
    rules = (
        EmailServiceRule(
            service_id="email.svc.t_reg",
            name="MockRegistered",
            domain="exists.example.org",
            category="SaaS",
            method="GET",
            check_url="https://exists.example.org/u/{md5}.json",
            payload_type="none",
            payload_template=None,
            headers={},
            exists_status=(200,),
            absent_status=(404,),
            exists_markers=('"exists":true',),
            absent_markers=('"exists":false',),
            rate_limit_markers=(),
            check_kind="public_profile_api",
        ),
        EmailServiceRule(
            service_id="email.svc.t_unreg",
            name="MockUnreg",
            domain="unreg.example.org",
            category="SaaS",
            method="POST",
            check_url="https://unreg.example.org/check",
            payload_type="json",
            payload_template={"email": "{email}"},
            headers={},
            exists_status=(200,),
            absent_status=(404,),
            exists_markers=('"taken":true',),
            absent_markers=('"taken":false',),
            rate_limit_markers=(),
            check_kind="signup_availability",
        ),
        EmailServiceRule(
            service_id="email.svc.t_rl",
            name="MockRateLimit",
            domain="rl.example.org",
            category="SaaS",
            method="GET",
            check_url="https://rl.example.org/{email_encoded}",
            payload_type="none",
            payload_template=None,
            headers={},
            exists_status=(200,),
            absent_status=(404,),
            exists_markers=(),
            absent_markers=(),
            rate_limit_markers=(),
            check_kind="signup_availability",
        ),
        EmailServiceRule(
            service_id="email.svc.t_cap",
            name="MockCaptcha",
            domain="cap.example.org",
            category="SaaS",
            method="GET",
            check_url="https://cap.example.org/{email_encoded}",
            payload_type="none",
            payload_template=None,
            headers={},
            exists_status=(200,),
            absent_status=(404,),
            exists_markers=(),
            absent_markers=(),
            rate_limit_markers=(),
            check_kind="signup_availability",
        ),
    )

    def handler(req: httpx.Request) -> httpx.Response:
        u = str(req.url)
        if "exists.example.org" in u:
            return httpx.Response(200, json={"exists": True})
        if "unreg.example.org" in u:
            assert json.loads(req.content) == {"email": "alice@example.com"}
            return httpx.Response(200, json={"taken": False})
        if "rl.example.org" in u:
            return httpx.Response(429, text="Too many requests")
        if "cap.example.org" in u:
            return httpx.Response(200, text="<html>Just a moment... cf-browser-verification</html>")
        raise AssertionError(u)

    engine = EmailRegistrationEngineModule(services=rules)
    ctx: dict[str, Any] = {
        "investigation_id": "inv-email-reg-1",
        "email_registration_transport": httpx.MockTransport(handler),
        "email_registration_concurrency": 4,
    }
    findings = await engine.run("alice@example.com", context=ctx)
    rep = ctx["_email_registration_report"]

    assert rep["attempted"] == 4
    assert rep["registered"] == 1
    assert rep["unregistered"] == 1
    assert rep["rate_limited"] == 1
    assert rep["captcha_blocked"] == 1
    assert len(findings) == 1
    assert findings[0]["data"]["service_name"] == "MockRegistered"


@pytest.mark.asyncio
async def test_opensanctions_ransomware_and_pastes_modules(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify OpenSanctions, Ransomware.live, and PSBDMP/GitLab/CodePen leak modules."""
    from opentrace.core import ssrf as ssrf_mod
    from opentrace.modules.security import threat_leak_intel as tl_mod

    orig_create = ssrf_mod.create_safe_client

    def handler(req: httpx.Request) -> httpx.Response:
        u = str(req.url)
        if "api.opensanctions.org" in u:
            return httpx.Response(
                200,
                json={
                    "results": [
                        {
                            "id": "Q12345",
                            "caption": "Acme Holdings Ltd",
                            "schema": "Company",
                            "datasets": ["us_ofac_sdn"],
                            "properties": {"topics": ["sanction"], "country": ["ir"]},
                        }
                    ]
                },
            )
        if "api.ransomware.live" in u:
            return httpx.Response(
                200,
                json=[
                    {
                        "victim": "Acme Corp",
                        "group": "lockbit3",
                        "discovered": "2026-01-15",
                        "website": "acme.com",
                        "country": "US",
                    }
                ],
            )
        if "psbdmp.ws" in u:
            return httpx.Response(
                200, json=[{"id": "xyz999", "time": "2026-02-01", "tags": "keys"}]
            )
        if "gitlab.com" in u:
            return httpx.Response(
                200,
                json=[
                    {
                        "id": 12,
                        "path_with_namespace": "sec/acme-env",
                        "web_url": "https://gitlab.com/sec/acme-env",
                    }
                ],
            )
        if "codepen.io" in u:
            return httpx.Response(200, text='<a href="https://codepen.io/dev/pen/AbCdE">pen</a>')
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)
    monkeypatch.setattr(
        tl_mod,
        "create_safe_client",
        lambda **kw: orig_create(
            transport=transport, **{k: v for k, v in kw.items() if k != "transport"}
        ),
    )

    os_hits = await OpenSanctionsModule().run("Acme Holdings", {"investigation_id": "inv-sec"})
    assert len(os_hits) == 1
    assert os_hits[0]["finding_type"] == "sanctions_pep_candidate"

    rw_hits = await RansomwareLeaksModule().run("acme.com", {"investigation_id": "inv-sec"})
    assert len(rw_hits) == 1
    assert rw_hits[0]["data"]["group"] == "lockbit3"

    paste_hits = await PublicPasteLeakSearchModule().run(
        "acme.com", {"investigation_id": "inv-sec"}
    )
    assert len(paste_hits) == 3
    names = {f["source_name"] for f in paste_hits}
    assert names == {"PSBDMP Pastes", "GitLab Public Code", "CodePen Public Pens"}


@pytest.mark.asyncio
async def test_passive_dns_and_origin_ip_detection(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify Cloudflare IP detection, SPF parsing, and non-CDN historical origin-IP flagging."""
    assert is_cloudflare_or_cdn_ip("104.21.45.12") is True
    assert is_cloudflare_or_cdn_ip("198.51.100.42") is False

    provs, spf_ips = extract_spf_providers_and_ips(
        ["v=spf1 include:_spf.google.com ip4:203.0.113.77 -all"]
    )
    assert provs == ["Google Workspace"]
    assert spf_ips == ["203.0.113.77"]

    from opentrace.core import ssrf as ssrf_mod
    from opentrace.modules.web import passive_dns_origin as pd_mod

    orig_create = ssrf_mod.create_safe_client

    def handler(req: httpx.Request) -> httpx.Response:
        u = str(req.url)
        if "api.mnemonic.no" in u:
            return httpx.Response(
                200,
                json={
                    "data": [
                        {
                            "rrtype": "A",
                            "answer": "45.33.32.156",
                            "firstSeenTimestamp": 1700000000000,
                            "lastSeenTimestamp": 1710000000000,
                        },
                        {"rrtype": "A", "answer": "104.21.10.20"},
                    ]
                },
            )
        if "type=A" in u:
            return httpx.Response(200, json={"Answer": [{"data": "104.21.10.20"}]})
        if "type=MX" in u:
            return httpx.Response(200, json={"Answer": [{"data": "10 aspmx.l.google.com."}]})
        if "type=TXT" in u:
            return httpx.Response(
                200, json={"Answer": [{"data": "v=spf1 include:_spf.google.com ~all"}]}
            )
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)
    monkeypatch.setattr(
        pd_mod,
        "create_safe_client",
        lambda **kw: orig_create(
            transport=transport, **{k: v for k, v in kw.items() if k != "transport"}
        ),
    )

    findings = await PassiveDnsOriginModule().run("example.com", {"investigation_id": "inv-pdns"})
    assert len(findings) == 1
    d = findings[0]["data"]
    assert d["cdn_detected"] is True
    assert findings[0]["finding_type"] == "potential_origin_ip_behind_cdn"
    assert [c["ip"] for c in d["origin_ip_candidates"]] == ["45.33.32.156"]
    assert d["spf_mail_providers"] == ["Google Workspace"]


def test_behavioral_24x7_heatmap_timezone_and_similarity() -> None:
    """Verify circadian sleep-trough UTC offset inference and cross-platform temporal correlation."""
    # Simulate user in UTC+2 active 08:00..22:00 UTC (quiet 22:00..05:00 UTC -> local ~00:00..07:00)
    hist = [0, 0, 0, 0, 0, 1, 2, 5, 8, 9, 7, 6, 8, 7, 9, 8, 6, 5, 4, 3, 2, 1, 0, 0]
    tz = estimate_timezone_from_histogram(hist)
    assert tz is not None
    assert tz["inferred_utc_offset_hours"] in (1, 2, 3)

    # Identical 24h patterns score 1.0 similarity
    assert cosine_similarity_24h(hist, hist) == 1.0

    # End-to-end build_behavioral_analytics across two platforms sharing active window
    base_day = datetime(2026, 6, 1, 10, 0, tzinfo=UTC)
    posts_a = [{"created_at": (base_day + timedelta(hours=h)).isoformat()} for h in (0, 2, 4, 6, 8)]
    posts_b = [
        {"created_at": (base_day + timedelta(days=1, hours=h)).isoformat()} for h in (0, 2, 4, 6, 8)
    ]
    analytics = build_behavioral_analytics(
        [
            {"source_name": "GitHub", "status": "found", "data": {"commits": posts_a}},
            {"source_name": "Reddit", "status": "found", "data": {"posts": posts_b}},
        ]
    )
    assert analytics["has_sufficient_data"] is True
    assert analytics["total_events"] == 10
    assert len(analytics["matrix_7x24"]) == 7
    assert analytics["cross_platform_temporal_correlations"][0]["cosine_similarity"] == 1.0


def test_pdf_tlp_and_signed_evidence_zip_integrity() -> None:
    """Verify ReportLab TLP PDF export and signed Evidence ZIP MANIFEST.sha256 verification."""
    record: dict[str, Any] = {
        "id": "inv-export-test",
        "status": "completed",
        "created_at": "2026-12-06T12:00:00+00:00",
        "request": {"username": "octocat"},
        "summary": {
            "duration_seconds": 4.2,
            "by_status": {"found": 1, "unknown": 0},
            "metrics": {"registered": 100, "eligible": 50, "attempted": 50, "blocked": 1},
        },
        "findings": [
            {
                "id": "f-1",
                "module_id": "username.github",
                "source_name": "GitHub",
                "source_url": "https://github.com/octocat",
                "target_type": "username",
                "status": "found",
                "verification_status": "verified",
                "confidence": "high",
                "title": "GitHub: @octocat",
                "evidence": "Public REST API match",
                "observed_at": "2026-12-06T12:00:01+00:00",
                "evidence_hash": "deadbeef1234",
                "data": {"username": "octocat"},
            }
        ],
    }

    for level in ("WHITE", "GREEN", "AMBER", "RED"):
        pdf_bytes = export_pdf(record, tlp=level)
        assert pdf_bytes.startswith(b"%PDF")
        assert len(pdf_bytes) > 1500

    zip_bytes = export_evidence_zip(record, tlp="RED")
    with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
        names = set(zf.namelist())
        assert {
            "01_executive_dossier.pdf",
            "02_executive_report.html",
            "03_investigation_data.json",
            "04_findings_table.csv",
            "05_graph_entities.json",
            "05_graph_entities.graphml",
            "06_custody_certificate.json",
            "MANIFEST.sha256",
            "MANIFEST.json",
            "MANIFEST.sig.hmac-sha256",
        }.issubset(names)

        # Verify every SHA-256 entry in MANIFEST.sha256 matches actual file bytes in archive
        manifest_text = zf.read("MANIFEST.sha256").decode("utf-8")
        for line in manifest_text.strip().splitlines():
            expected_hash, fname = line.split("  ", 1)
            assert hashlib.sha256(zf.read(fname)).hexdigest() == expected_hash

        assert b"TLP:RED" in zf.read("02_executive_report.html")
        assert "TLP=TLP:RED" in zf.read("MANIFEST.sig.hmac-sha256").decode("utf-8")

    # Verify HTTP API endpoint returns PDF and Evidence ZIP cleanly
    app = create_app()
    mem = MemoryStorage()
    import asyncio

    asyncio.run(mem.save_investigation(record))
    app.dependency_overrides[get_storage] = lambda: mem
    client = TestClient(app)

    r_pdf = client.get("/api/v1/investigations/inv-export-test/export?format=pdf&tlp=GREEN")
    assert r_pdf.status_code == 200
    assert r_pdf.headers["content-type"] == "application/pdf"
    assert r_pdf.content.startswith(b"%PDF")

    r_zip = client.get(
        "/api/v1/investigations/inv-export-test/export?format=evidence_zip&tlp=AMBER"
    )
    assert r_zip.status_code == 200
    assert r_zip.headers["content-type"] == "application/zip"
    with zipfile.ZipFile(io.BytesIO(r_zip.content), "r") as zf2:
        assert "MANIFEST.sha256" in zf2.namelist()
