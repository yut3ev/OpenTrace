"""Deterministic unit & integration tests for the full Maigret database engine."""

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
from opentrace.core.orchestrator import InvestigationOrchestrator
from opentrace.modules.registry import ModuleRegistry, get_default_registry
from opentrace.modules.usernames.maigret_catalog import (
    MaigretDatasetCatalog,
    extract_maigret_profile_metadata,
    get_maigret_catalog,
    load_maigret_catalog,
)
from opentrace.modules.usernames.maigret_engine_provider import (
    MAIGRET_ENGINE_ID,
    MaigretEngineModule,
)
from opentrace.modules.usernames.sherlock_catalog import SHERLOCK_CATEGORIES
from opentrace.storage.memory import MemoryStorage

REPO_ROOT = Path(__file__).resolve().parents[2]
SOURCES_DIR = REPO_ROOT / "sources"


def _build_fixture_catalog(
    sites: dict[str, dict[str, Any]],
    tmp_path: Path,
    *,
    engines: dict[str, Any] | None = None,
) -> MaigretDatasetCatalog:
    ds_path = tmp_path / "maigret_dataset.json"
    meta_path = tmp_path / "maigret_meta.json"
    raw = {"sites": sites, "engines": engines or {}, "tags": ["coding", "social"]}
    raw_bytes = json.dumps(raw).encode("utf-8")
    ds_path.write_bytes(raw_bytes)
    meta = {
        "upstream_repo": "https://github.com/soxoj/maigret",
        "upstream_commit_sha": "testmaigretsha",
        "dataset_version": "v0.6.7+test",
        "license": "MIT",
        "sha256": hashlib.sha256(raw_bytes).hexdigest(),
    }
    meta_path.write_text(json.dumps(meta), encoding="utf-8")
    return load_maigret_catalog(dataset_path=ds_path, meta_path=meta_path)


def test_vendored_maigret_dataset_integrity_overlaps_and_categories() -> None:
    """Verify vendored 16k+ Maigret dataset checksum, overlaps, NSFW exclusion, and categories."""
    ds_path = SOURCES_DIR / "maigret_dataset.json"
    meta_path = SOURCES_DIR / "maigret_meta.json"
    lic_path = SOURCES_DIR / "MAIGRET_LICENSE"

    assert ds_path.exists()
    assert meta_path.exists()
    assert lic_path.exists()
    assert "MIT License" in lic_path.read_text(encoding="utf-8")

    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    actual_sha256 = hashlib.sha256(ds_path.read_bytes()).hexdigest()
    assert meta["sha256"] == actual_sha256
    assert meta["upstream_commit_sha"] == "092daf847bdb25cca9c2db96c6e03489d3d9ba40"
    assert meta["total_sites"] == 16656

    catalog = get_maigret_catalog()
    assert catalog.total_imported == 16656
    assert catalog.direct_unique_default_count > 2000
    assert catalog.all_unique_default_count > 14000
    assert catalog.overlap_sherlock_count > 400
    assert catalog.overlap_whatsmyname_count > 450

    unique_direct = catalog.select_eligible_sites(
        include_nsfw=False,
        exclude_overlaps=True,
        include_engines_sites=False,
    )
    assert all(not s.nsfw and not s.has_overlap and not s.is_engine_based for s in unique_direct)
    assert all(s.category in SHERLOCK_CATEGORIES for s in unique_direct)


def test_registry_counts_maigret_as_single_engine() -> None:
    """Verify unified Maigret engine is registered once alongside backwards-compat adapters."""
    reg = get_default_registry()
    maigret_engines = [m for m in reg.list_all() if m.metadata.id == MAIGRET_ENGINE_ID]
    assert len(maigret_engines) == 1
    assert maigret_engines[0].metadata.license == "MIT"
    assert maigret_engines[0].metadata.requires_api_key is False


def test_maigret_profile_metadata_extraction_html_and_json() -> None:
    """Verify user_id, language, country, and outbound bio_links extraction without noise."""
    html_body = """
    <html lang="ar-EG">
      <head>
        <meta property="og:title" content="Youssef Ali" />
        <meta property="og:description" content="Security engineer building OSS. https://youssef.dev/notes" />
        <meta property="og:image" content="https://cdn.example.net/avatar/42.png" />
        <meta name="geo.country" content="Egypt" />
        <script type="application/ld+json">
          {"@type": "Person", "identifier": "uid_88412", "sameAs": ["https://mastodon.social/@youssef", "https://cdnjs.cloudflare.com/x.js"]}
        </script>
      </head>
      <body data-user-id="88412">
        <a rel="me" href="https://github.com/youssef">GitHub</a>
        <a href="https://schema.org/Person">Schema</a>
      </body>
    </html>
    """
    extracted = extract_maigret_profile_metadata(
        html_body,
        "https://social.example.org/u/youssef",
        site_name="ExampleSocial",
        url_main="https://social.example.org/",
    )
    assert extracted["user_id"] == "uid_88412"
    assert extracted["language"] == "ar-EG"
    assert extracted["country"] == "Egypt"
    assert extracted["display_name"] == "Youssef Ali"
    assert extracted["avatar_url"] == "https://cdn.example.net/avatar/42.png"
    assert "https://youssef.dev/notes" in extracted["bio_links"]
    assert "https://mastodon.social/@youssef" in extracted["bio_links"]
    assert "https://github.com/youssef" in extracted["bio_links"]
    assert all("schema.org" not in u and "cdnjs" not in u for u in extracted["bio_links"])

    json_body = json.dumps(
        {
            "user": {
                "id": 990011,
                "name": "Nora Dev",
                "language": "en",
                "country": "DE",
                "website": "https://nora.example.io",
            }
        }
    )
    extracted_json = extract_maigret_profile_metadata(
        json_body,
        "https://api.example.org/users/nora",
        site_name="ApiPlatform",
        url_main="https://api.example.org/",
        is_json=True,
    )
    assert extracted_json["user_id"] == "990011"
    assert extracted_json["language"] == "en"
    assert extracted_json["country"] == "DE"
    assert extracted_json["bio_links"] == ["https://nora.example.io"]


@pytest.mark.asyncio
async def test_maigret_rules_dedup_and_engine_resolution(tmp_path: Path) -> None:
    """Verify presenseStrs, absenceStrs, errors map, GitHub/Sherlock overlap dedup, and forum engine template."""
    sites: dict[str, dict[str, Any]] = {
        "GitHub": {
            "url": "https://github.com/{username}",
            "urlMain": "https://github.com",
            "checkType": "status_code",
            "tags": ["coding"],
            "alexaRank": 50,
        },
        "RichPortal": {
            "url": "https://richportal.example.com/u/{username}",
            "urlMain": "https://richportal.example.com",
            "checkType": "message",
            "presenseStrs": ["Member since"],
            "absenceStrs": ["No such member"],
            "tags": ["coding", "de"],
            "alexaRank": 100,
        },
        "MissingPresense": {
            "url": "https://ambig.example.org/{username}",
            "urlMain": "https://ambig.example.org",
            "checkType": "message",
            "presenseStrs": ["Verified Profile"],
            "absenceStrs": ["User deleted"],
            "alexaRank": 200,
        },
        "RateLimitedForum": {
            "urlMain": "https://community.example.net",
            "urlSubpath": "/forum",
            "engine": "XenForo",
            "tags": ["forum"],
            "alexaRank": 300,
        },
        "AdultExcluded": {
            "url": "https://adult.example.org/{username}",
            "urlMain": "https://adult.example.org",
            "checkType": "status_code",
            "tags": ["nsfw"],
            "alexaRank": 150,
        },
    }
    engines = {
        "XenForo": {
            "site": {
                "checkType": "message",
                "url": "{urlMain}{urlSubpath}/members/?username={username}",
                "absenceStrs": ["The specified member cannot be found."],
                "errors": {"Please try again later": "Search flood control"},
            }
        }
    }
    catalog = _build_fixture_catalog(sites, tmp_path, engines=engines)
    engine = MaigretEngineModule(catalog=catalog)

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url == "https://richportal.example.com/u/youssef":
            return httpx.Response(
                200,
                text=(
                    '<html lang="de"><head><meta name="geo.country" content="Germany">'
                    '<meta property="og:description" content="Member since 2021 - https://blog.youssef.dev">'
                    '</head><body data-user-id="7711"><a rel="me" href="https://codeberg.org/youssef">Codeberg</a></body></html>'
                ),
            )
        if url == "https://ambig.example.org/youssef":
            return httpx.Response(200, text="<html><body>Some unrelated banner</body></html>")
        if url == "https://community.example.net/forum/members/?username=youssef":
            return httpx.Response(200, text="Please try again later")
        raise AssertionError(f"Unexpected URL requested: {url}")

    ctx: dict[str, Any] = {
        "investigation_id": "inv-maigret-1",
        "maigret_transport": httpx.MockTransport(handler),
        "maigret_dedup_overlaps": True,
        "maigret_include_engines": True,
        "maigret_include_nsfw": False,
        "maigret_max_sites": 0,
    }
    findings = await engine.run("youssef", context=ctx)
    rep = ctx["_maigret_report"]

    # GitHub overlaps Sherlock and was deduplicated; AdultExcluded excluded by NSFW flag
    assert rep["excluded_overlaps"] == 1
    assert rep["eligible_for_investigation"] == 3
    assert rep["attempted"] == 3
    assert rep["found"] == 1
    assert rep["not_found"] == 1  # Homepage redirect cleanly classified as not_found
    assert rep["rate_limited"] == 1
    assert rep["profiles_with_extracted_metadata"] == 1

    found = next(f for f in findings if f["status"] == "found")
    assert found["data"]["account_id"] == "7711"
    assert found["data"]["language"] == "de"
    assert found["data"]["country"] == "Germany"
    assert "https://codeberg.org/youssef" in found["data"]["bio_links"]


@pytest.mark.asyncio
async def test_maigret_enriches_unified_profile_and_persists(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify extracted user_id, language, country, and bio_links merge into UnifiedIntelligenceProfile."""
    sites = {
        "DevPortalX": {
            "url": "https://devportalx.example.io/@{username}",
            "urlMain": "https://devportalx.example.io",
            "checkType": "status_code",
            "tags": ["coding"],
            "alexaRank": 120,
        }
    }
    catalog = _build_fixture_catalog(sites, tmp_path)
    engine = MaigretEngineModule(catalog=catalog)

    reg = ModuleRegistry()
    reg.register(engine)
    storage = MemoryStorage()
    orch = InvestigationOrchestrator(storage=storage, registry=reg)

    transport = httpx.MockTransport(
        lambda req: httpx.Response(
            200,
            text=(
                '<html lang="fr"><head>'
                '<meta property="og:title" content="Samir Haddad">'
                '<meta name="geo.country" content="France">'
                '<meta property="og:description" content="Cloud architect at https://samir.dev">'
                '</head><body data-user-id="dev_5521"></body></html>'
            ),
        )
    )
    from opentrace.core import ssrf as ssrf_mod
    from opentrace.modules.usernames import maigret_engine_provider as me_mod

    orig_create = ssrf_mod.create_safe_client
    monkeypatch.setattr(
        me_mod,
        "create_safe_client",
        lambda **kw: orig_create(
            transport=transport, **{k: v for k, v in kw.items() if k != "transport"}
        ),
    )

    resp = await orch.run_investigation(
        InvestigationRequest(
            username="samirh",
            maigret_enabled=True,
            sherlock_enabled=False,
        )
    )

    assert resp.maigret_execution is not None
    assert resp.maigret_execution["found"] == 1
    assert resp.maigret_execution["profiles_with_extracted_metadata"] == 1
    assert resp.unified_profile is not None

    acc = resp.unified_profile.accounts[0]
    assert acc.platform == "DevPortalX"
    assert acc.account_id == "dev_5521"
    assert acc.language == "fr"
    assert acc.country == "France"
    assert "https://samir.dev" in acc.bio_links

    assert any(a.value == "dev_5521" for a in resp.unified_profile.external_user_ids)
    assert any(a.value == "fr" for a in resp.unified_profile.languages)
    assert any(a.value == "France" for a in resp.unified_profile.countries)
    assert any(w.value == "https://samir.dev" for w in resp.unified_profile.websites_and_social)

    persisted = await storage.get_investigation(resp.id)
    assert persisted is not None
    assert persisted["maigret_execution"]["found"] == 1


@pytest.mark.asyncio
async def test_maigret_cancellation_and_checkpoint_resumability(tmp_path: Path) -> None:
    """Verify partial cancellation accounting and checkpoint resume."""
    sites = {
        "FastNode": {
            "url": "https://fastnode.example.org/{username}",
            "urlMain": "https://fastnode.example.org",
            "checkType": "status_code",
            "alexaRank": 10,
        },
        "SlowNode": {
            "url": "https://slownode.example.org/{username}",
            "urlMain": "https://slownode.example.org",
            "checkType": "status_code",
            "alexaRank": 20,
        },
    }
    catalog = _build_fixture_catalog(sites, tmp_path)
    engine = MaigretEngineModule(catalog=catalog)

    async def handler(request: httpx.Request) -> httpx.Response:
        if "fastnode.example.org" in str(request.url):
            return httpx.Response(200, text="<title>ali</title>")
        await asyncio.sleep(5.0)
        return httpx.Response(404)

    done_ev = asyncio.Event()
    ctx: dict[str, Any] = {
        "investigation_id": "inv-maigret-cancel",
        "maigret_transport": httpx.MockTransport(handler),
        "maigret_concurrency": 2,
        "on_maigret_site_result": lambda _r: done_ev.set(),
    }

    task = asyncio.create_task(engine.run("ali", context=ctx))
    await asyncio.wait_for(done_ev.wait(), timeout=5.0)
    await asyncio.sleep(0.05)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task

    rep = ctx["_maigret_report"]
    assert rep["cancelled"] is True
    assert rep["attempted"] == 1
    assert rep["remaining"] == 1

    resume_ctx: dict[str, Any] = {
        "investigation_id": "inv-maigret-cancel",
        "maigret_transport": httpx.MockTransport(lambda req: httpx.Response(404)),
        "maigret_completed_sites": rep["completed_source_ids"],
    }
    resumed = await engine.run("ali", context=resume_ctx)
    assert resumed == []
    assert resume_ctx["_maigret_report"]["resumed_from_checkpoint"] == 1
    assert resume_ctx["_maigret_report"]["not_found"] == 1


def test_maigret_fastapi_endpoints() -> None:
    """Verify /api/v1/maigret/meta and /api/v1/maigret/sites endpoints."""
    app = create_app()
    client = TestClient(app)

    meta_resp = client.get("/api/v1/maigret/meta")
    assert meta_resp.status_code == 200
    meta = meta_resp.json()
    assert meta["engine_id"] == MAIGRET_ENGINE_ID
    assert meta["total_imported"] == 16656
    assert meta["overlap_sherlock"] > 400
    assert meta["direct_unique_default"] > 2000

    sites_resp = client.get(
        "/api/v1/maigret/sites", params={"category": "Developer Platforms", "limit": 25}
    )
    assert sites_resp.status_code == 200
    data = sites_resp.json()
    assert data["total_matching"] > 100
    assert len(data["sites"]) <= 25
    assert all(not s["overlaps_sherlock"] and not s["overlaps_whatsmyname"] for s in data["sites"])
