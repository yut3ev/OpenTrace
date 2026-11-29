"""Phase 3 & 4: End-to-end functional integration tests and security regression tests."""

from __future__ import annotations

from typing import Any

import pytest
import respx
from fastapi.testclient import TestClient
from httpx import Response

from opentrace.api.app import create_app
from opentrace.api.dependencies import reset_dependencies
from opentrace.api.schemas.investigation import InvestigationRequest
from opentrace.config import reset_settings
from opentrace.core.ai_analyst import LocalAIAnalyst
from opentrace.core.auth import create_access_token
from opentrace.core.case_management import CaseManager
from opentrace.core.correlation import build_edges, build_relationship_timeline, extract_entities
from opentrace.core.cti import ThreatIntelEngine
from opentrace.core.errors import ValidationError
from opentrace.core.evidence_vault import EvidenceVault
from opentrace.core.exif_engine import ExifEngine, generate_satellite_urls
from opentrace.core.geoint import GeoPoint, detect_spatial_contradictions
from opentrace.core.monitoring import ScheduledMonitoringEngine
from opentrace.core.orchestrator import InvestigationOrchestrator
from opentrace.modules.email.syntax import EmailSyntaxModule
from opentrace.modules.people.name_intel_module import NameIntelligenceModule
from opentrace.modules.phone.numbering import PhoneNumberingModule
from opentrace.modules.registry import ModuleRegistry
from opentrace.modules.usernames.github import GitHubUsernameModule
from opentrace.modules.usernames.gitlab import GitLabUsernameModule
from opentrace.modules.web.domain_intel import DomainIntelligenceModule
from opentrace.reports.csv_report import export_csv
from opentrace.reports.html_report import export_html
from opentrace.reports.json_report import export_json
from opentrace.storage.memory import MemoryStorage


@pytest.mark.asyncio
@respx.mock
async def test_full_username_pipeline_e2e(tmp_path: Any) -> None:
    """Test complete workflow: username -> collect -> normalize -> provenance -> unified profile -> graph -> timeline -> vault -> reports."""
    registry = ModuleRegistry()
    registry.register(GitHubUsernameModule())
    registry.register(GitLabUsernameModule())

    storage = MemoryStorage()
    orchestrator = InvestigationOrchestrator(registry=registry, storage=storage)

    respx.get("https://api.github.com/users/octocat").mock(
        return_value=Response(
            200,
            json={
                "login": "octocat",
                "id": 583231,
                "name": "The Octocat",
                "bio": "GitHub mascot",
                "avatar_url": "https://avatars.githubusercontent.com/u/583231?v=4",
                "company": "@github",
                "blog": "https://github.blog",
                "location": "San Francisco, CA",
                "public_repos": 8,
                "followers": 9500,
                "following": 9,
                "created_at": "2011-01-25T18:44:36Z",
                "updated_at": "2026-03-01T10:00:00Z",
                "html_url": "https://github.com/octocat",
            },
        )
    )
    respx.get("https://gitlab.com/api/v4/users?username=octocat").mock(
        return_value=Response(
            200,
            json=[
                {
                    "id": 12345,
                    "username": "octocat",
                    "name": "Mona Octocat",
                    "avatar_url": "https://gitlab.com/uploads/-/system/user/avatar/12345/avatar.png",
                    "web_url": "https://gitlab.com/octocat",
                    "state": "active",
                }
            ],
        )
    )

    resp = await orchestrator.run_investigation(InvestigationRequest(username="octocat"))
    assert resp.status.value == "completed"
    assert len(resp.findings) >= 2
    assert resp.unified_profile is not None
    assert len(resp.profiles) >= 2
    assert len(resp.profile_relationships) >= 1

    # Correlation graph & timeline
    entities = extract_entities([f.model_dump() for f in resp.findings])
    edges = build_edges(entities, [f.model_dump() for f in resp.findings])
    timeline = build_relationship_timeline(edges)
    assert len(entities) > 0
    assert len(edges) > 0
    assert len(timeline) == len(edges)

    # Evidence vault storage
    vault = EvidenceVault()
    ev_item = vault.store_artifact(
        investigation_id=resp.id,
        source_id="username.github",
        target_uri="https://api.github.com/users/octocat",
        http_status=200,
        headers={"content-type": "application/json"},
        raw_payload='{"login":"octocat"}',
        investigator_id="test-suite",
        mime_type="application/json",
    )
    assert vault.verify_artifact_integrity(ev_item.artifact_id) is True

    # Reports
    dumped = resp.model_dump()
    assert "octocat" in export_json(dumped)
    assert "profile_id" in export_csv(dumped)
    assert "Unified Profiles" in export_html(dumped)


@pytest.mark.asyncio
async def test_email_phone_name_and_domain_workflows() -> None:
    """Test Email, Phone, Name, and Domain modules with controlled fixtures."""
    email_res = await EmailSyntaxModule().run("alice.example@gmail.com")
    assert len(email_res) == 1
    assert email_res[0]["status"] == "info"

    phone_res = await PhoneNumberingModule().run("+14155552671")
    assert len(phone_res) >= 1
    assert phone_res[0]["status"] in ("found", "info")

    name_res = await NameIntelligenceModule().run("Ahmed Mohamed")
    assert len(name_res) >= 1

    with respx.mock:
        respx.get("https://crt.sh/?q=example.com&output=json").mock(
            return_value=Response(200, json=[{"name_value": "example.com"}])
        )
        respx.get("https://example.com/.well-known/security.txt").mock(return_value=Response(404))
        respx.get("https://example.com").mock(
            return_value=Response(
                200,
                text="<html><head><title>Example Domain</title></head><body></body></html>",
                headers={"content-type": "text/html"},
            )
        )
        dom_res = await DomainIntelligenceModule().run("example.com")
        assert len(dom_res) >= 1
        assert dom_res[0]["status"] in ("found", "info")


@pytest.mark.asyncio
async def test_geoint_cti_monitoring_case_and_ai_offline(tmp_path: Any) -> None:
    """Test GEOINT, CTI STIX export, Monitoring snapshot diff, Case management, and AI fallback."""
    # 1. GEOINT
    from urllib.parse import urlparse

    cop, nasa = generate_satellite_urls(30.0444, 31.2357, "2026-03-01")
    assert urlparse(cop).hostname == "browser.dataprocess.copernicus.eu"
    assert urlparse(nasa).hostname == "worldview.earthdata.nasa.gov"

    alerts = detect_spatial_contradictions(
        [
            GeoPoint(
                latitude=30.0444,
                longitude=31.2357,
                label="Cairo",
                country="Egypt",
                source_platform="A",
            ),
            GeoPoint(
                latitude=51.5074,
                longitude=-0.1278,
                label="London",
                country="UK",
                source_platform="B",
            ),
        ],
        threshold_km=500.0,
    )
    assert len(alerts) == 1
    tel = ExifEngine.extract_from_bytes(b"not-an-image")
    assert tel.has_exif is False

    # 2. CTI
    cti = ThreatIntelEngine()
    cti_findings = [
        {
            "id": "f1",
            "status": "found",
            "source_name": "Test",
            "source_url": "https://evil.ru/login",
            "data": {"domain": "mailinator.com", "email": "x@mailinator.com"},
        }
    ]
    iocs = cti.extract_iocs(cti_findings)
    assert len(iocs) >= 2
    stix = cti.export_stix21_bundle("inv-1", "octocat", cti_findings)
    assert stix["type"] == "bundle"

    # 3. Monitoring snapshot diff
    mon = ScheduledMonitoringEngine()
    target = mon.register_target("octocat")
    diff1 = mon.compare_snapshots(
        target,
        [{"id": "1", "source_name": "GitHub", "status": "found", "matched_identifier": "octocat"}],
    )
    assert diff1["unseen_new_findings_count"] == 1
    diff2 = mon.compare_snapshots(
        target,
        [{"id": "1", "source_name": "GitHub", "status": "found", "matched_identifier": "octocat"}],
    )
    assert diff2["unseen_new_findings_count"] == 0  # deduplicated

    # 4. Case Management
    cm = CaseManager(db_path=str(tmp_path / "cases.db"))
    case = cm.create_case(title="Test Case", description="Integration test case", owner_id="user-1")
    cm.add_target(case.case_id, "username", "octocat")
    assert "octocat" in cm.generate_case_report(case.case_id, fmt="markdown")

    # 5. Local AI Analyst offline fallback
    analyst = LocalAIAnalyst(host="http://127.0.0.1:19999")  # closed local port
    res = await analyst.analyze_investigation(
        "octocat",
        [{"id": "1", "source_name": "GitHub", "status": "found", "title": "GitHub octocat"}],
    )
    assert res.is_available is False
    assert "[Evidence #1]" in res.executive_summary or any(
        "[Evidence #1]" in item for item in res.key_findings
    )


def test_security_regressions_phase4(monkeypatch: Any) -> None:
    """Regression tests for Phase 4 confirmed security & tenant-isolation fixes."""
    # 1. LocalAIAnalyst must reject non-loopback hosts by default
    with pytest.raises(ValidationError):
        LocalAIAnalyst(host="https://evil.example.com:11434")

    # 2. Auth enforcement on geoint, monitoring, cases when OPENTRACE_REQUIRE_AUTH=true
    monkeypatch.setenv("OPENTRACE_STORAGE_MODE", "memory")
    monkeypatch.setenv("OPENTRACE_REQUIRE_AUTH", "true")
    monkeypatch.setenv("OPENTRACE_JWT_SECRET", "test-secret-with-at-least-32-characters-long")
    reset_settings()
    reset_dependencies()

    app = create_app()
    client = TestClient(app)

    assert client.get("/api/v1/geoint/satellite?latitude=0&longitude=0").status_code == 401
    assert client.get("/api/v1/monitoring/targets").status_code == 401
    assert client.get("/api/v1/cases").status_code == 401

    # 3. Authenticated user tenant isolation on cases + SSRF check on monitoring webhook
    token = create_access_token(subject="user-123", email="u@example.com", role="user")
    # Seed user in storage so get_optional_user resolves user-123
    from opentrace.api.dependencies import get_app_settings, get_storage

    storage = get_storage(get_app_settings())
    import asyncio

    asyncio.run(
        storage.create_user(
            {
                "id": "user-123",
                "email": "u@example.com",
                "hashed_password": "x",
                "name": "User",
                "role": "user",
                "is_active": True,
                "preferences": {},
                "created_at": "2026-01-01T00:00:00Z",
                "updated_at": "2026-01-01T00:00:00Z",
            }
        )
    )
    headers = {"Authorization": f"Bearer {token}"}

    # SSRF webhook blocked
    bad_mon = client.post(
        "/api/v1/monitoring/targets",
        json={"target_query": "octocat", "alert_webhook_url": "http://169.254.169.254/latest"},
        headers=headers,
    )
    assert bad_mon.status_code == 400

    # Cases use user["id"] properly (no KeyError and proper owner_id)
    case_res = client.post("/api/v1/cases", json={"title": "Auth Case"}, headers=headers)
    assert case_res.status_code == 201
    assert case_res.json()["owner_id"] == "user-123"
