"""Unit & integration tests for the Breach Intelligence & Exposure Analysis module."""

from __future__ import annotations

import asyncio
import sqlite3
import urllib.parse
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from opentrace.api.app import create_app
from opentrace.modules.breach import (
    BreachIntelligenceOrchestrator,
    BreachProviderAdapter,
    BreachSearchRequest,
    BreachSearchType,
    BreachVerificationStatus,
    ExposureFinding,
    IPObservationKind,
    ProviderAvailability,
    XposedOrNotAdapter,
    compute_search_hmac,
    mask_identifier,
    redact_breach_payload,
)
from opentrace.modules.breach.providers import (
    HashtrayGravatarAdapter,
    HudsonRockAdapter,
    LeakCheckAdapter,
    compute_keccak512_hex,
)
from opentrace.storage.memory import MemoryStorage
from opentrace.storage.migrations.runner import run_migrations
from opentrace.storage.sqlite import SQLiteStorage


class _MockAdapter(BreachProviderAdapter):
    def __init__(
        self,
        provider_id: str,
        name: str,
        supported: list[BreachSearchType],
        findings: list[ExposureFinding] | None = None,
        status: str = "succeeded",
        reason: str = "ok",
        delay: float = 0.0,
        raise_exc: Exception | None = None,
        requires_api_key: bool = False,
        env_key_name: str | None = None,
    ) -> None:
        self.provider_id = provider_id
        self.name = name
        self.supported_search_types = supported
        self.requires_api_key = requires_api_key
        self.env_key_name = env_key_name
        super().__init__()
        self._findings = findings or []
        self._status = status
        self._reason = reason
        self._delay = delay
        self._raise_exc = raise_exc
        self.called = False

    async def query(
        self, normalized_query: str, search_type: BreachSearchType
    ) -> tuple[list[ExposureFinding], str, str]:
        self.called = True
        if self._delay:
            await asyncio.sleep(self._delay)
        if self._raise_exc:
            raise self._raise_exc
        return list(self._findings), self._status, self._reason


def test_masking_and_hmac_no_raw_pii() -> None:
    assert mask_identifier("alice@example.com", BreachSearchType.email) == "al***@example.com"
    assert mask_identifier("johndoe", BreachSearchType.username) == "jo***oe"
    h1 = compute_search_hmac("Alice@Example.com", BreachSearchType.email)
    h2 = compute_search_hmac("alice@example.com", BreachSearchType.email)
    assert h1 == h2
    assert "alice" not in h1


def test_redaction_strips_prohibited_credential_fields() -> None:
    dirty = {
        "breach": "ExampleBreach",
        "password": "secret123",
        "hashed_password": "$2b$12$abc",
        "cookies": "session=xyz",
        "token": "tok_123",
        "nested": {"raw_dump": "line1", "safe": "metadata"},
    }
    clean = redact_breach_payload(dirty)
    assert "password" not in clean
    assert "hashed_password" not in clean
    assert "cookies" not in clean
    assert "token" not in clean
    assert "raw_dump" not in clean["nested"]
    assert clean["nested"]["safe"] == "metadata"
    assert clean["breach"] == "ExampleBreach"


@pytest.mark.asyncio
async def test_all_six_search_types_and_validation() -> None:
    finding = ExposureFinding(
        provider_id="mock",
        provider_name="MockProvider",
        breach_name="MockBreach",
        affected_domain="example.com",
        incident_date="2023-05-01",
        exposed_data_categories=["Emails"],
        verification_status=BreachVerificationStatus.reported_exposure,
    )
    adapter = _MockAdapter(
        "mock",
        "MockProvider",
        list(BreachSearchType),
        findings=[finding],
    )
    orch = BreachIntelligenceOrchestrator(storage=MemoryStorage(), providers=[adapter])

    res_email = await orch.search(
        BreachSearchRequest(query="Test@Example.com", search_type=BreachSearchType.email)
    )
    assert res_email.masked_query == "te***@example.com"
    assert len(res_email.incidents) == 1

    res_user = await orch.search(
        BreachSearchRequest(query="test_user", search_type=BreachSearchType.username)
    )
    assert res_user.search_type == BreachSearchType.username

    res_name = await orch.search(
        BreachSearchRequest(query="Jane   Doe", search_type=BreachSearchType.name)
    )
    assert res_name.incidents[0].confidence == "low"
    assert res_name.incidents[0].verification_status == BreachVerificationStatus.unverified_claim
    assert any("heuristic" in w.lower() for w in res_name.warnings)

    res_phone = await orch.search(
        BreachSearchRequest(query="+1 415 555 2671", search_type=BreachSearchType.phone)
    )
    assert res_phone.search_type == BreachSearchType.phone

    res_ip4 = await orch.search(
        BreachSearchRequest(query="93.184.216.34", search_type=BreachSearchType.ip)
    )
    assert res_ip4.ip_version == 4

    res_ip6 = await orch.search(
        BreachSearchRequest(
            query="2606:2800:220:1:248:1893:25c8:1946", search_type=BreachSearchType.ip
        )
    )
    assert res_ip6.ip_version == 6

    with pytest.raises(ValueError, match="Private"):
        await orch.search(BreachSearchRequest(query="127.0.0.1", search_type=BreachSearchType.ip))

    with pytest.raises(ValueError, match="authorization"):
        await orch.search(
            BreachSearchRequest(
                query="example.org", search_type=BreachSearchType.domain, domain_authorized=False
            )
        )

    res_dom = await orch.search(
        BreachSearchRequest(
            query="example.org",
            search_type=BreachSearchType.domain,
            domain_authorized=True,
            authorization_purpose="Security assessment",
        )
    )
    assert res_dom.authorization_scope == "authorized_organizational"


@pytest.mark.asyncio
async def test_unsupported_type_not_invoked_and_missing_key_skipped() -> None:
    email_only = _MockAdapter("email_only", "EmailOnly", [BreachSearchType.email])
    needs_key = _MockAdapter(
        "needs_key",
        "NeedsKey",
        [BreachSearchType.username],
        requires_api_key=True,
        env_key_name="NONEXISTENT_TEST_BREACH_KEY",
    )
    orch = BreachIntelligenceOrchestrator(providers=[email_only, needs_key])
    res = await orch.search(
        BreachSearchRequest(query="target_user", search_type=BreachSearchType.username)
    )
    assert not email_only.called
    assert not needs_key.called
    statuses = {r.provider_id: r.status for r in res.provider_runs}
    assert statuses["email_only"] == "unsupported"
    assert statuses["needs_key"] == "skipped"


@pytest.mark.asyncio
async def test_timeout_and_exception_isolation() -> None:
    slow = _MockAdapter("slow", "SlowProvider", [BreachSearchType.email], delay=0.5)
    broken = _MockAdapter(
        "broken",
        "BrokenProvider",
        [BreachSearchType.email],
        raise_exc=RuntimeError("boom"),
    )
    healthy = _MockAdapter(
        "healthy",
        "HealthyProvider",
        [BreachSearchType.email],
        findings=[
            ExposureFinding(
                provider_id="healthy",
                provider_name="HealthyProvider",
                breach_name="AlphaBreach",
                incident_date="2022-01-01",
            )
        ],
    )
    orch = BreachIntelligenceOrchestrator(
        providers=[slow, broken, healthy], provider_timeout_seconds=0.05
    )
    res = await orch.search(
        BreachSearchRequest(query="user@example.com", search_type=BreachSearchType.email)
    )
    assert res.successful_providers == 1
    assert res.failed_providers == 2
    assert len(res.incidents) == 1


@pytest.mark.asyncio
async def test_deduplication_and_confidence_upgrade() -> None:
    f1 = ExposureFinding(
        provider_id="p1",
        provider_name="ProviderOne",
        breach_name="MegaCorp",
        affected_domain="megacorp.com",
        incident_date="2021-03-10",
        exposed_data_categories=["Emails"],
        reported_record_count=1000,
    )
    f2 = ExposureFinding(
        provider_id="p2",
        provider_name="ProviderTwo",
        breach_name="MegaCorp",
        affected_domain="megacorp.com",
        incident_date="2021-03-10",
        exposed_data_categories=["Usernames"],
        reported_record_count=5000,
    )
    p1 = _MockAdapter("p1", "ProviderOne", [BreachSearchType.email], findings=[f1])
    p2 = _MockAdapter("p2", "ProviderTwo", [BreachSearchType.email], findings=[f2])
    orch = BreachIntelligenceOrchestrator(providers=[p1, p2])
    res = await orch.search(
        BreachSearchRequest(query="user@example.com", search_type=BreachSearchType.email)
    )
    assert len(res.incidents) == 1
    inc = res.incidents[0]
    assert inc.confidence == "high"
    assert inc.verification_status == BreachVerificationStatus.confirmed_source_match
    assert inc.reported_record_count == 5000
    assert inc.exposed_data_categories == ["Emails", "Usernames"]


@pytest.mark.asyncio
async def test_xposedornot_retry_after_and_kanon_sha3_512_prefix(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[str] = []

    class _FakeResponse:
        def __init__(
            self, status_code: int, payload: Any = None, headers: dict[str, str] | None = None
        ):
            self.status_code = status_code
            self._payload = payload or {}
            self.headers = headers or {}

        def json(self) -> Any:
            return self._payload

    class _FakeClient:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            pass

        async def __aenter__(self) -> _FakeClient:
            return self

        async def __aexit__(self, *args: Any) -> None:
            return None

        async def get(self, url: str, headers: dict[str, str] | None = None) -> _FakeResponse:
            calls.append(url)
            if "check-email" in url or "breach-analytics" in url:
                return _FakeResponse(429, headers={"Retry-After": "12"})
            if "pass/anon/" in url:
                prefix = url.rsplit("/", 1)[-1]
                return _FakeResponse(
                    200,
                    {"SearchPassAnon": {"anon": prefix, "char": "D", "count": "42"}},
                )
            return _FakeResponse(404)

    monkeypatch.setattr(
        "opentrace.modules.breach.providers.create_safe_client", lambda **kw: _FakeClient()
    )

    adapter = XposedOrNotAdapter()
    findings, status, reason = await adapter.query("alice@example.com", BreachSearchType.email)
    assert findings == []
    assert status == "rate_limited"
    assert "12" in reason
    assert (
        adapter.get_availability(BreachSearchType.email)
        == ProviderAvailability.temporarily_unavailable
    )

    # Reset circuit to test k-anonymity Keccak-512 10-char prefix
    adapter._circuit_open_until = 0.0
    pw_res = await adapter.check_kanon_prefix("CandidateInput_99")
    expected_prefix = compute_keccak512_hex(b"CandidateInput_99")[:10]
    assert pw_res["prefix_sent"] == expected_prefix
    assert pw_res["algorithm"] == "keccak_512_k_anon"
    assert pw_res["exposed"] is True
    assert pw_res["count"] == 42
    assert any(expected_prefix in c for c in calls)
    assert all("CandidateInput_99" not in c for c in calls)


@pytest.mark.asyncio
async def test_sqlite_migration_v3_and_persistence(tmp_path: Path) -> None:
    db_file = tmp_path / "breach_test.db"
    highest = run_migrations(str(db_file))
    assert highest >= 3

    conn = sqlite3.connect(str(db_file))
    tables = {
        row[0]
        for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
    }
    conn.close()
    assert {
        "breach_searches",
        "breach_incidents",
        "breach_findings",
        "breach_provider_runs",
    } <= tables

    storage = SQLiteStorage(str(db_file))
    adapter = _MockAdapter(
        "mock",
        "MockProvider",
        [BreachSearchType.ip],
        findings=[
            ExposureFinding(
                provider_id="mock",
                provider_name="MockProvider",
                breach_name="IPRep",
                ip_observation_kind=IPObservationKind.public_ip_reputation,
            )
        ],
    )
    orch = BreachIntelligenceOrchestrator(storage=storage, providers=[adapter])
    saved = await orch.search(
        BreachSearchRequest(query="93.184.216.34", search_type=BreachSearchType.ip),
        user_id="user-123",
    )
    loaded = await storage.get_breach_search(saved.search_id)
    assert loaded is not None
    assert loaded.search_id == saved.search_id
    assert loaded.ip_version == 4
    listed = await storage.list_breach_searches(user_id="user-123")
    assert len(listed) == 1
    assert await storage.delete_breach_search(saved.search_id) is True
    assert await storage.get_breach_search(saved.search_id) is None


def test_csv_formula_injection_and_html_escaping() -> None:
    orch = BreachIntelligenceOrchestrator(providers=[])
    from opentrace.modules.breach.models import BreachIncident, BreachSearch

    search = BreachSearch(
        masked_query="al***@example.com",
        query_hmac="abc123",
        search_type=BreachSearchType.email,
        normalized_query="al***@example.com",
        incidents=[
            BreachIncident(
                breach_name="=CMD|'/C calc'!A0",
                affected_domain="<script>alert(1)</script>",
                exposed_data_categories=["+1234"],
            )
        ],
    )
    csv_text, _ = orch.render_export(search, "csv")
    assert "'=CMD" in csv_text
    assert "'+1234" in csv_text

    html_text, _ = orch.render_export(search, "html")
    assert "<script>" not in html_text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_text


def test_api_routes_and_auth_isolation(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OPENTRACE_STORAGE_MODE", "memory")
    monkeypatch.setenv("OPENTRACE_REQUIRE_AUTH", "false")
    app = create_app()
    client = TestClient(app)

    r_prov = client.get("/api/v1/breach/providers")
    assert r_prov.status_code == 200
    assert any(p["provider_id"] == "xposedornot" for p in r_prov.json())

    r_bad_dom = client.post(
        "/api/v1/breach/search",
        json={"query": "example.org", "search_type": "domain", "domain_authorized": False},
    )
    assert r_bad_dom.status_code == 400


@pytest.mark.asyncio
async def test_hudsonrock_public_osint_and_redaction(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []

    class _FakeResponse:
        def __init__(self, status_code: int, payload: Any = None):
            self.status_code = status_code
            self._payload = payload or {}

        def json(self) -> Any:
            return self._payload

    class _FakeClient:
        async def __aenter__(self) -> _FakeClient:
            return self

        async def __aexit__(self, *args: Any) -> None:
            return None

        async def get(self, url: str, **kwargs: Any) -> _FakeResponse:
            calls.append(url)
            if "search-by-email" in url:
                return _FakeResponse(
                    200,
                    {
                        "stealers": [
                            {
                                "stealer_family": "RedLine",
                                "date_compromised": "2023-08-15",
                                "computer_name": "PC-VICTIM",
                                "operating_system": "Windows 11",
                                "ip": "198.51.100.25",
                                "malware_path": "C:\\Users\\Victim\\malware.exe",
                                "credentials": [
                                    {
                                        "url": "https://service.com",
                                        "username": "alice",
                                        "password": "SuperSecretPassword123!",
                                    }
                                ],
                            }
                        ]
                    },
                )
            if "search-by-username" in url:
                return _FakeResponse(
                    200,
                    {
                        "stealers": [
                            {
                                "stealer_family": "Racoon",
                                "date_compromised": "2024-01-10",
                                "computer_name": "DESKTOP-TEST",
                            }
                        ]
                    },
                )
            return _FakeResponse(404)

    monkeypatch.setattr(
        "opentrace.modules.breach.providers.create_safe_client", lambda **kw: _FakeClient()
    )

    adapter = HudsonRockAdapter()
    assert adapter.requires_api_key is False
    assert adapter.get_availability(BreachSearchType.email) == ProviderAvailability.operational

    findings, status, reason = await adapter.query("alice@victim.com", BreachSearchType.email)
    assert status == "succeeded"
    assert len(findings) == 1
    f = findings[0]
    assert "Infostealer Infection" in f.breach_name
    assert any("RedLine" in cat for cat in f.exposed_data_categories)
    # Verify raw credentials and passwords were redacted
    assert "SuperSecretPassword123!" not in f.breach_name
    assert "SuperSecretPassword123!" not in str(f.exposed_data_categories)

    # Test username query
    u_findings, u_status, _ = await adapter.query("admin_user", BreachSearchType.username)
    assert u_status == "succeeded"
    assert len(u_findings) == 1
    assert any("Racoon" in cat for cat in u_findings[0].exposed_data_categories)

    # Test unsupported search type rejection
    bad_findings, bad_status, _ = await adapter.query("+12025550199", BreachSearchType.phone)
    assert bad_status == "unsupported"
    assert bad_findings == []


@pytest.mark.asyncio
async def test_leakcheck_public_osint(monkeypatch: pytest.MonkeyPatch) -> None:
    class _FakeResponse:
        def __init__(self, status_code: int, payload: Any = None):
            self.status_code = status_code
            self._payload = payload or {}

        def json(self) -> Any:
            return self._payload

    class _FakeClient:
        async def __aenter__(self) -> _FakeClient:
            return self

        async def __aexit__(self, *args: Any) -> None:
            return None

        async def get(self, url: str, **kwargs: Any) -> _FakeResponse:
            if "api/public" in url:
                return _FakeResponse(
                    200,
                    {
                        "success": True,
                        "found": 4,
                        "sources": ["Collection1", "ExploitIn", "AntiPublic"],
                    },
                )
            return _FakeResponse(404)

    monkeypatch.setattr(
        "opentrace.modules.breach.providers.create_safe_client", lambda **kw: _FakeClient()
    )

    adapter = LeakCheckAdapter()
    assert adapter.requires_api_key is False
    findings, status, reason = await adapter.query("target@domain.org", BreachSearchType.email)
    assert status == "succeeded"
    assert len(findings) == 3
    source_names = {f.breach_name for f in findings}
    assert source_names == {"Collection1", "ExploitIn", "AntiPublic"}
    assert all(f.reported_record_count == 4 for f in findings)


@pytest.mark.asyncio
async def test_hashtray_gravatar_adapter(monkeypatch: pytest.MonkeyPatch) -> None:
    class _FakeResponse:
        def __init__(self, status_code: int, payload: Any = None):
            self.status_code = status_code
            self._payload = payload or {}

        def json(self) -> Any:
            return self._payload

    class _FakeClient:
        async def __aenter__(self) -> _FakeClient:
            return self

        async def __aexit__(self, *args: Any) -> None:
            return None

        async def get(self, url: str, **kwargs: Any) -> _FakeResponse:
            parsed = urllib.parse.urlsplit(url)
            if parsed.hostname in ("gravatar.com", "www.gravatar.com", "en.gravatar.com"):
                return _FakeResponse(
                    200,
                    {
                        "entry": [
                            {
                                "id": "12345",
                                "hash": "d41d8cd98f00b204e9800998ecf8427e",
                                "preferredUsername": "gravataruser",
                                "displayName": "Gravatar User",
                                "currentLocation": "Earth",
                                "aboutMe": "Security Researcher",
                                "urls": [{"value": "https://example.com", "title": "Blog"}],
                            }
                        ]
                    },
                )
            return _FakeResponse(404)

    monkeypatch.setattr(
        "opentrace.modules.breach.providers.create_safe_client", lambda **kw: _FakeClient()
    )

    adapter = HashtrayGravatarAdapter()
    findings, status, reason = await adapter.query(
        "gravataruser@example.com", BreachSearchType.email
    )
    assert status == "succeeded"
    assert len(findings) == 1
    assert "Gravatar Public Profile" in findings[0].breach_name
    assert "Gravatar User" in findings[0].breach_name
    assert findings[0].visibility == "public"
    assert "Location: Earth" in findings[0].exposed_data_categories


@pytest.mark.asyncio
async def test_orchestrator_search_type_capability_and_states() -> None:
    email_adapter = _MockAdapter(
        "email_prov",
        "EmailProv",
        [BreachSearchType.email],
        findings=[],
        status="no_match",
    )
    phone_adapter = _MockAdapter(
        "phone_prov",
        "PhoneProv",
        [BreachSearchType.phone],
        findings=[
            ExposureFinding(
                provider_id="phone_prov",
                provider_name="PhoneProv",
                breach_name="PhoneBreach2024",
            )
        ],
        status="succeeded",
    )

    storage = MemoryStorage()
    orch = BreachIntelligenceOrchestrator(storage=storage, providers=[email_adapter, phone_adapter])

    # 1. Search with IP (no provider supports it) -> completed_no_compatible
    res_ip = await orch.search(
        BreachSearchRequest(query="1.1.1.1", search_type=BreachSearchType.ip)
    )
    assert res_ip.execution_state == "completed_no_compatible"
    assert len(res_ip.findings) == 0
    assert all(r.status == "unsupported" for r in res_ip.provider_runs)

    # 2. Search with Phone -> only phone_adapter runs as succeeded, email_adapter is unsupported
    res_phone = await orch.search(
        BreachSearchRequest(query="+12025550123", search_type=BreachSearchType.phone)
    )
    assert res_phone.execution_state == "completed_found"
    assert len(res_phone.findings) == 1
    phone_run = next(r for r in res_phone.provider_runs if r.provider_id == "phone_prov")
    assert phone_run.status == "succeeded"
    email_run = next(r for r in res_phone.provider_runs if r.provider_id == "email_prov")
    assert email_run.status == "unsupported"

    # 3. Search with Email -> email_adapter runs and returns no_match -> completed_no_exposure
    res_email = await orch.search(
        BreachSearchRequest(query="someone@clean.com", search_type=BreachSearchType.email)
    )
    assert res_email.execution_state == "completed_no_exposure"
    assert len(res_email.findings) == 0
    email_run2 = next(r for r in res_email.provider_runs if r.provider_id == "email_prov")
    assert email_run2.status == "no_match"
