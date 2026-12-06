"""Deterministic unit & integration tests for the native Sherlock dataset & engine."""

from __future__ import annotations

import asyncio
import hashlib
import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from opentrace.api.app import create_app
from opentrace.api.schemas.investigation import InvestigationRequest
from opentrace.core.deduplication import deduplicate_findings
from opentrace.core.orchestrator import InvestigationOrchestrator
from opentrace.modules.registry import ModuleRegistry, get_default_registry
from opentrace.modules.usernames.sherlock_catalog import (
    SHERLOCK_CATEGORIES,
    SherlockDatasetCatalog,
    classify_sherlock_site,
    get_sherlock_catalog,
    load_sherlock_catalog,
)
from opentrace.modules.usernames.sherlock_engine import (
    SHERLOCK_ENGINE_ID,
    SherlockEngineModule,
    normalize_sherlock_username,
)
from opentrace.storage.memory import MemoryStorage

REPO_ROOT = Path(__file__).resolve().parents[2]
SOURCES_DIR = REPO_ROOT / "sources"


def _build_fixture_catalog(
    entries: dict[str, dict[str, Any]], tmp_path: Path
) -> SherlockDatasetCatalog:
    ds_path = tmp_path / "sherlock_dataset.json"
    meta_path = tmp_path / "sherlock_meta.json"
    raw = {"$schema": "https://example.org/schema.json", **entries}
    raw_bytes = json.dumps(raw).encode("utf-8")
    ds_path.write_bytes(raw_bytes)
    meta = {
        "upstream_repo": "https://github.com/sherlock-project/sherlock",
        "upstream_commit_sha": "testsha123456",
        "dataset_version": "v0.16.2+test",
        "license": "MIT",
        "sha256": hashlib.sha256(raw_bytes).hexdigest(),
    }
    meta_path.write_text(json.dumps(meta), encoding="utf-8")
    return load_sherlock_catalog(dataset_path=ds_path, meta_path=meta_path)


def test_vendored_sherlock_dataset_completeness_and_integrity() -> None:
    """Verify vendored dataset checksum, commit metadata, license, and 481 sites."""
    ds_path = SOURCES_DIR / "sherlock_dataset.json"
    meta_path = SOURCES_DIR / "sherlock_meta.json"
    lic_path = SOURCES_DIR / "SHERLOCK_LICENSE"

    assert ds_path.exists()
    assert meta_path.exists()
    assert lic_path.exists()
    assert "MIT License" in lic_path.read_text(encoding="utf-8")

    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    actual_sha256 = hashlib.sha256(ds_path.read_bytes()).hexdigest()
    assert meta["sha256"] == actual_sha256
    assert meta["upstream_commit_sha"] == "8d04b636979db6f0895c16e2526e7e21f0184526"
    assert meta["total_sites"] == 481
    assert meta["default_safe_sites"] == 462
    assert meta["nsfw_sites"] == 19
    assert meta["schema_warnings_count"] == 0

    catalog = get_sherlock_catalog()
    assert catalog.total_imported == 481
    assert catalog.valid_count == 481
    assert catalog.enabled_default_count == 462
    assert catalog.nsfw_count == 19
    assert len(catalog.sites_by_id) == 481

    # NSFW excluded by default; included only when explicitly toggled
    default_selected = catalog.select_eligible_sites(include_nsfw=False)
    all_selected = catalog.select_eligible_sites(include_nsfw=True)
    assert len(default_selected) == 462
    assert len(all_selected) == 481
    assert all(not s.nsfw for s in default_selected)

    # Every site is mapped to one of the 11 documented categories with provenance marked
    for site in catalog.sites:
        assert site.category in SHERLOCK_CATEGORIES
        assert site.category_inferred is True
        assert site.category_source == "opentrace_domain_keyword_classifier"
        assert site.source_id.startswith("sherlock.site.")


def test_registry_counts_sherlock_as_single_engine() -> None:
    """Ensure Sherlock is registered as ONE engine rather than 481 adapters."""
    reg = get_default_registry()
    sherlock_engines = [m for m in reg.list_all() if m.metadata.id == SHERLOCK_ENGINE_ID]
    assert len(sherlock_engines) == 1
    assert sherlock_engines[0].metadata.license == "MIT"
    assert sherlock_engines[0].metadata.requires_api_key is False


def test_category_mapper_classification() -> None:
    """Verify domain and keyword mapping across categories."""
    cat, source, inferred = classify_sherlock_site("GitHub", "https://github.com/")
    assert cat == "Developer Platforms"
    assert source == "opentrace_domain_keyword_classifier"
    assert inferred is True

    cat2, _, _ = classify_sherlock_site("Lichess", "https://lichess.org/")
    assert cat2 == "Gaming"


def test_username_normalization_and_safety() -> None:
    assert normalize_sherlock_username("  @alice_99 ") == "alice_99"
    with pytest.raises(ValueError):
        normalize_sherlock_username("   ")
    with pytest.raises(ValueError):
        normalize_sherlock_username("alice bob")
    with pytest.raises(ValueError):
        normalize_sherlock_username("alice/evil")


@pytest.mark.asyncio
async def test_sherlock_rule_classification_and_false_positive_guards(tmp_path: Path) -> None:
    """Cover status_code, message, response_url, POST payload, soft-404, CAPTCHA, login, rate-limit, timeout."""
    entries: dict[str, dict[str, Any]] = {
        "DevFound": {
            "errorType": "status_code",
            "url": "https://example.org/u/{}",
            "urlMain": "https://example.org/",
            "regexCheck": "^[a-z0-9_]{3,20}$",
        },
        "DevMissing": {
            "errorType": "status_code",
            "url": "https://example.org/missing/{}",
            "urlMain": "https://example.org/",
        },
        "Soft404Site": {
            "errorType": "status_code",
            "url": "https://example.org/soft404/{}",
            "urlMain": "https://example.org/",
        },
        "HomepageRedirectSite": {
            "errorType": "status_code",
            "url": "https://landing.example.org/profile/{}",
            "urlMain": "https://landing.example.org/",
        },
        "MessageNotFoundSite": {
            "errorType": "message",
            "errorMsg": ["No user matches", "Account closed"],
            "url": "https://msg.example.org/{}",
            "urlMain": "https://msg.example.org/",
        },
        "ResponseUrlMissing": {
            "errorType": "response_url",
            "errorUrl": "https://redir.example.org/not-found",
            "url": "https://redir.example.org/users/{}",
            "urlMain": "https://redir.example.org/",
        },
        "CaptchaBlockedSite": {
            "errorType": "status_code",
            "url": "https://waf.example.org/{}",
            "urlMain": "https://waf.example.org/",
        },
        "LoginGateSite": {
            "errorType": "status_code",
            "url": "https://auth.example.org/p/{}",
            "urlMain": "https://auth.example.org/",
        },
        "RateLimitedSite": {
            "errorType": "message",
            "errorMsg": ['"taken":false', "The resource is being rate limited"],
            "url": "https://api.example.org",
            "urlProbe": "https://api.example.org/check",
            "urlMain": "https://api.example.org/",
            "request_method": "POST",
            "request_payload": {"username": "{}"},
        },
        "TimeoutSite": {
            "errorType": "status_code",
            "url": "https://slow.example.org/{}",
            "urlMain": "https://slow.example.org/",
        },
        "RegexRejectedSite": {
            "errorType": "status_code",
            "url": "https://numeric.example.org/{}",
            "urlMain": "https://numeric.example.org/",
            "regexCheck": "^[0-9]+$",
        },
        "NSFWAdultSite": {
            "errorType": "status_code",
            "url": "https://nsfw.example.org/{}",
            "urlMain": "https://nsfw.example.org/",
            "isNSFW": True,
        },
    }

    catalog = _build_fixture_catalog(entries, tmp_path)
    engine = SherlockEngineModule(catalog=catalog)

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url == "https://example.org/u/alice_1":
            return httpx.Response(
                200, text="<html><title>alice_1 profile</title><body>Bio</body></html>"
            )
        if url == "https://example.org/missing/alice_1":
            return httpx.Response(404, text="Not Found")
        if url == "https://example.org/soft404/alice_1":
            return httpx.Response(
                200,
                text="<html><title>User not found</title><p>Sorry, this user does not exist</p></html>",
            )
        if url == "https://landing.example.org/profile/alice_1":
            # Redirect to homepage with 200
            return httpx.Response(
                302,
                headers={"Location": "https://landing.example.org/"},
            )
        if url == "https://landing.example.org/":
            return httpx.Response(200, text="<html><title>Welcome to Landing</title></html>")
        if url == "https://msg.example.org/alice_1":
            return httpx.Response(200, text="<html>Account closed for policy reason</html>")
        if url == "https://redir.example.org/users/alice_1":
            return httpx.Response(302, headers={"Location": "https://redir.example.org/not-found"})
        if url == "https://redir.example.org/not-found":
            return httpx.Response(200, text="Cannot find user")
        if url == "https://waf.example.org/alice_1":
            return httpx.Response(
                200, text="<html><title>Just a moment...</title>cf-browser-verification</html>"
            )
        if url == "https://auth.example.org/p/alice_1":
            return httpx.Response(
                302, headers={"Location": "https://auth.example.org/login?next=/p/alice_1"}
            )
        if url == "https://auth.example.org/login?next=/p/alice_1":
            return httpx.Response(200, text="<html>Sign in to continue</html>")
        if url == "https://api.example.org/check" and request.method == "POST":
            body = json.loads(request.content.decode("utf-8"))
            assert body == {"username": "alice_1"}
            return httpx.Response(429, text="The resource is being rate limited")
        if url == "https://slow.example.org/alice_1":
            raise httpx.ReadTimeout("Simulated read timeout")
        raise AssertionError(f"Unexpected URL requested: {url}")

    transport = httpx.MockTransport(handler)
    ctx: dict[str, Any] = {
        "investigation_id": "inv-test-1",
        "sherlock_transport": transport,
        "sherlock_include_nsfw": False,
        "sherlock_concurrency": 4,
    }

    findings = await engine.run("alice_1", context=ctx)
    report = ctx["_sherlock_report"]

    # NSFW excluded by default: 11 eligible out of 12 total
    assert report["total_imported"] == 12
    assert report["enabled_sites"] == 11
    assert report["eligible_for_investigation"] == 11
    assert report["attempted"] == 11
    assert report["remaining"] == 0
    assert report["found"] == 1
    assert report["inconclusive"] == 1  # HomepageRedirectSite retained as candidate
    assert (
        report["not_found"] == 4
    )  # DevMissing, Soft404Site, MessageNotFoundSite, ResponseUrlMissing
    assert report["blocked"] == 2  # CaptchaBlockedSite, LoginGateSite
    assert report["rate_limited"] == 1  # RateLimitedSite
    assert report["timeout"] == 1  # TimeoutSite
    assert report["skipped"] == 1  # RegexRejectedSite

    # Findings retain found + inconclusive candidates without fabricating dates/ownership
    assert len(findings) == 2
    by_name = {f["source_name"]: f for f in findings}
    assert by_name["DevFound"]["status"] == "found"
    assert by_name["DevFound"]["verification_status"] == "verified"
    assert by_name["DevFound"]["confidence"] == "high"
    assert by_name["DevFound"]["source_id"].startswith("sherlock.site.")
    assert by_name["HomepageRedirectSite"]["status"] == "unknown"
    assert by_name["HomepageRedirectSite"]["verification_status"] == "candidate"
    assert by_name["HomepageRedirectSite"]["finding_type"] == "candidate_account"


@pytest.mark.asyncio
async def test_deduplication_merges_native_and_sherlock_without_duplicates(tmp_path: Path) -> None:
    """Verify overlapping canonical URLs deduplicate cleanly across OpenTrace modules and Sherlock."""
    entries = {
        "GitHub": {
            "errorType": "status_code",
            "url": "https://github.com/{}",
            "urlMain": "https://github.com/",
        }
    }
    catalog = _build_fixture_catalog(entries, tmp_path)
    engine = SherlockEngineModule(catalog=catalog)

    transport = httpx.MockTransport(
        lambda req: httpx.Response(200, text="<html><title>octocat (Octocat)</title></html>")
    )
    ctx: dict[str, Any] = {"investigation_id": "inv-dup", "sherlock_transport": transport}
    sherlock_findings = await engine.run("octocat", context=ctx)

    native_finding = {
        "id": "native-gh-1",
        "module_id": "username.github",
        "source_name": "GitHub",
        "source_url": "https://github.com/octocat",
        "target_type": "username",
        "status": "found",
        "evidence": "GitHub REST API confirmed user octocat",
        "data": {"originating_engine": "opentrace_native", "username": "octocat"},
    }

    merged = deduplicate_findings([native_finding, *sherlock_findings])
    assert len(merged) == 1
    assert set(merged[0]["data"]["originating_engines"]) == {"opentrace_native", "sherlock"}


@pytest.mark.asyncio
async def test_sherlock_cancellation_and_resumability(tmp_path: Path) -> None:
    """Verify partial accounting on cancellation and clean checkpoint resume."""
    entries = {
        "FastSite": {
            "errorType": "status_code",
            "url": "https://fast.example.org/{}",
            "urlMain": "https://fast.example.org/",
        },
        "HangSite": {
            "errorType": "status_code",
            "url": "https://hang.example.org/{}",
            "urlMain": "https://hang.example.org/",
        },
    }
    catalog = _build_fixture_catalog(entries, tmp_path)
    engine = SherlockEngineModule(catalog=catalog)

    async def async_handler(request: httpx.Request) -> httpx.Response:
        if "fast.example.org" in str(request.url):
            return httpx.Response(200, text="<title>bob</title>")
        await asyncio.sleep(5.0)
        return httpx.Response(404)

    fast_done = asyncio.Event()
    transport = httpx.MockTransport(async_handler)
    ctx: dict[str, Any] = {
        "investigation_id": "inv-cancel",
        "sherlock_transport": transport,
        "sherlock_concurrency": 2,
        "on_sherlock_site_result": lambda _res: fast_done.set(),
    }

    task = asyncio.create_task(engine.run("bob", context=ctx))
    # Deterministically wait until FastSite completes before cancelling HangSite
    await asyncio.wait_for(fast_done.wait(), timeout=5.0)
    await asyncio.sleep(0.05)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task

    partial_report = ctx["_sherlock_report"]
    assert partial_report["cancelled"] is True
    assert partial_report["attempted"] == 1
    assert partial_report["remaining"] == 1
    completed_ids = partial_report["completed_source_ids"]
    assert completed_ids == ["sherlock.site.fastsite"]

    # Resume skipping completed FastSite; HangSite now resolves cleanly
    resume_transport = httpx.MockTransport(lambda req: httpx.Response(404))
    resume_ctx: dict[str, Any] = {
        "investigation_id": "inv-cancel",
        "sherlock_transport": resume_transport,
        "sherlock_completed_sites": completed_ids,
    }
    resumed_findings = await engine.run("bob", context=resume_ctx)
    resume_report = resume_ctx["_sherlock_report"]
    assert resumed_findings == []
    assert resume_report["resumed_from_checkpoint"] == 1
    assert resume_report["attempted"] == 1
    assert resume_report["not_found"] == 1


@pytest.mark.asyncio
async def test_orchestrator_end_to_end_persistence_and_dossier_profile(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify full InvestigationOrchestrator execution, storage persistence, and dossier enrichment."""
    entries = {
        "CodeForge": {
            "errorType": "status_code",
            "url": "https://codeforge.example.com/{}",
            "urlMain": "https://codeforge.example.com/",
        },
        "AmbPortal": {
            "errorType": "status_code",
            "url": "https://amb.example.com/u/{}",
            "urlMain": "https://amb.example.com/",
        },
    }
    catalog = _build_fixture_catalog(entries, tmp_path)
    engine = SherlockEngineModule(catalog=catalog)

    reg = ModuleRegistry()
    reg.register(engine)
    storage = MemoryStorage()
    orch = InvestigationOrchestrator(storage=storage, registry=reg)

    # Inject deterministic HTTP transport for Sherlock engine via patched client
    transport = httpx.MockTransport(
        lambda req: (
            httpx.Response(200, text="<html><title>jdoe - CodeForge</title></html>")
            if "codeforge.example.com" in str(req.url)
            else httpx.Response(302, headers={"Location": "https://amb.example.com/"})
            if "u/jdoe" in str(req.url)
            else httpx.Response(200, text="<html>Home</html>")
        )
    )
    from opentrace.core import ssrf as ssrf_mod
    from opentrace.modules.usernames import sherlock_engine as se_mod

    orig_create = ssrf_mod.create_safe_client
    monkeypatch.setattr(
        se_mod,
        "create_safe_client",
        lambda **kw: orig_create(
            transport=transport, **{k: v for k, v in kw.items() if k != "transport"}
        ),
    )

    resp = await orch.run_investigation(
        InvestigationRequest(
            username="jdoe",
            sherlock_enabled=True,
            sherlock_include_nsfw=False,
        )
    )

    assert resp.sherlock_execution is not None
    assert resp.sherlock_execution["found"] == 1
    assert resp.sherlock_execution["inconclusive"] == 1
    assert resp.summary.metrics.attempted == 1
    assert resp.summary.metrics.succeeded == 1

    # Dossier UnifiedProfile only includes confirmed accounts and never fabricates source creation dates/phones
    assert resp.unified_profile is not None
    codeforge_acc = next(
        (a for a in resp.unified_profile.accounts if a.platform == "CodeForge"), None
    )
    assert codeforge_acc is not None
    assert codeforge_acc.created_at is None
    assert codeforge_acc.updated_at is None
    assert all(a.platform != "AmbPortal" for a in resp.unified_profile.accounts)
    assert all(
        ev.event_type == "first_observed"
        and (ev.timestamp_kind.value if hasattr(ev.timestamp_kind, "value") else ev.timestamp_kind)
        == "first_observed"
        for ev in resp.unified_profile.timeline
    )
    assert "phone_number" in resp.unified_profile.missing_or_restricted_fields

    # Verify persisted record reloads cleanly with Sherlock execution metadata
    persisted = await storage.get_investigation(resp.id)
    assert persisted is not None
    assert persisted["sherlock_execution"]["found"] == 1
    assert len(persisted["source_executions"]) == 1
    assert persisted["source_executions"][0]["source_id"] == SHERLOCK_ENGINE_ID


def test_sherlock_fastapi_endpoints() -> None:
    """Verify /api/v1/sherlock/meta and /api/v1/sherlock/sites endpoints."""
    app = create_app()
    client = TestClient(app)

    meta_resp = client.get("/api/v1/sherlock/meta")
    assert meta_resp.status_code == 200
    meta = meta_resp.json()
    assert meta["engine_id"] == SHERLOCK_ENGINE_ID
    assert meta["total_imported"] == 481
    assert meta["enabled_default"] == 462
    assert meta["category_inferred"] is True

    sites_resp = client.get("/api/v1/sherlock/sites", params={"category": "Developer Platforms"})
    assert sites_resp.status_code == 200
    sites_data = sites_resp.json()
    assert sites_data["total_matching"] > 10
    assert all(s["category"] == "Developer Platforms" for s in sites_data["sites"])
