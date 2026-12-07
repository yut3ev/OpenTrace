"""Unit tests for InfoStealer metadata (redacted), Cloud/Secret exposure, and Visual OSINT pHash."""

from __future__ import annotations

import io
import json

import httpx
import pytest
from fastapi.testclient import TestClient
from PIL import Image, ImageDraw

from opentrace.api.app import app
from opentrace.core.visual_osint import (
    build_reverse_image_links,
    cluster_avatar_hashes,
    cluster_remote_avatars,
    compute_dhash_from_bytes,
    extract_visual_metadata_from_bytes,
    hamming_distance,
)
from opentrace.modules.registry import get_default_registry
from opentrace.modules.security.cloud_secret_scanner import (
    CloudSecretExposureModule,
    mask_secret_snippet,
)
from opentrace.modules.security.infostealer_intel import (
    InfoStealerBreachMetadataModule,
    redact_credential_record,
)


def _make_png_bytes(variant: str = "a", size: tuple[int, int] = (64, 64)) -> bytes:
    img = Image.new("RGB", size, (240, 240, 240))
    draw = ImageDraw.Draw(img)
    if variant == "a":
        draw.rectangle([8, 8, size[0] // 2, size[1] // 2], fill=(20, 40, 120))
        draw.ellipse([size[0] // 3, size[1] // 3, size[0] - 8, size[1] - 8], fill=(200, 60, 40))
    else:
        draw.polygon(
            [(size[0] // 2, 4), (size[0] - 4, size[1] - 4), (4, size[1] - 4)],
            fill=(10, 140, 60),
        )
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def test_redact_credential_record_never_leaks_plaintext() -> None:
    raw = {
        "stealer_family": "RedLine",
        "password": "SuperSecretPassword123!",
        "top_passwords": ["Hunter2!", "Admin2026"],
        "nested": {"raw_password": "LeakMe99"},
    }
    cleaned = redact_credential_record(raw)
    serialized = json.dumps(cleaned)
    assert "SuperSecretPassword123!" not in serialized
    assert "Hunter2!" not in serialized
    assert "LeakMe99" not in serialized
    assert cleaned["password"] == "***REDACTED***"


@pytest.mark.asyncio
async def test_infostealer_module_redacts_passwords(monkeypatch: pytest.MonkeyPatch) -> None:
    async def _noop_validate(_url: str) -> None:
        return None

    monkeypatch.setattr(
        "opentrace.modules.security.infostealer_intel.validate_safe_url_async",
        _noop_validate,
    )
    monkeypatch.setenv("HIBP_API_KEY", "hibp-test")
    monkeypatch.setenv("LEAKCHECK_API_KEY", "lc-test")
    monkeypatch.setenv("DEHASHED_API_KEY", "dh-test")
    monkeypatch.setenv("DEHASHED_EMAIL", "analyst@example.com")
    monkeypatch.delenv("INTELX_API_KEY", raising=False)

    fake_stripe = "sk_" + "live_51TestSecretTokenValue12345"

    def _handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "cavalier.hudsonrock.com" in url:
            return httpx.Response(
                200,
                json={
                    "stealers": [
                        {
                            "stealer_family": "LummaC2",
                            "date_compromised": "2026-01-15T10:00:00Z",
                            "operating_system": "Windows 11",
                            "top_passwords": ["PlaintextPass1!"],
                            "top_logins": ["alice@example.com"],
                        }
                    ]
                },
            )
        if "haveibeenpwned.com" in url:
            return httpx.Response(
                200,
                json=[
                    {
                        "Name": "ExampleCorp",
                        "BreachDate": "2025-11-01",
                        "Domain": "example.com",
                        "DataClasses": ["Email addresses", "Passwords"],
                        "IsVerified": True,
                    }
                ],
            )
        if "leakcheck.io" in url:
            return httpx.Response(
                200,
                json={
                    "result": [
                        {
                            "source": {"name": "StealerDump2026", "breach_date": "2026-02"},
                            "fields": ["email", "password"],
                            "password": "NeverStoreThisRawPassword",
                        }
                    ]
                },
            )
        if "api.dehashed.com" in url:
            return httpx.Response(
                200,
                json={
                    "entries": [
                        {
                            "database_name": "Collection1",
                            "email": "alice@example.com",
                            "password": "DeHashedRawSecretValue",
                            "hashed_password": "abc",
                        }
                    ]
                },
            )
        return httpx.Response(404)

    mod = InfoStealerBreachMetadataModule()
    findings = await mod.run(
        "alice@example.com",
        {"investigation_id": "inv-sec-1", "infostealer_transport": httpx.MockTransport(_handler)},
    )
    assert len(findings) == 1
    f = findings[0]
    assert f["status"] == "found"
    assert f["data"]["raw_passwords_redacted"] is True
    assert f["data"]["stealer_count"] == 1
    assert f["data"]["breach_count"] == 3

    dumped = json.dumps(f)
    assert "PlaintextPass1!" not in dumped
    assert "NeverStoreThisRawPassword" not in dumped
    assert "DeHashedRawSecretValue" not in dumped


@pytest.mark.asyncio
async def test_cloud_secret_exposure_scanner_mocked(monkeypatch: pytest.MonkeyPatch) -> None:
    async def _noop_validate(_url: str) -> None:
        return None

    monkeypatch.setattr(
        "opentrace.modules.security.cloud_secret_scanner.validate_safe_url_async",
        _noop_validate,
    )
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)

    masked = mask_secret_snippet("AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE")
    assert "AKIAIOSFODNN7EXAMPLE" not in masked
    assert "***REDACTED***" in masked

    fake_stripe = "sk_" + "live_51TestSecretTokenValue12345"

    def _handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "grep.app/api/search" in url:
            return httpx.Response(
                200,
                json={
                    "hits": {
                        "hits": [
                            {
                                "repo": {"raw": "acme/infra"},
                                "path": {"raw": ".env.production"},
                                "content": {"snippet": f"STRIPE={fake_stripe}"},
                            }
                        ]
                    }
                },
            )
        if "gitlab.com/api/v4/search" in url:
            return httpx.Response(200, json=[])
        if "acme-backup.s3.amazonaws.com" in url:
            return httpx.Response(
                200, text="<ListBucketResult><Name>acme-backup</Name></ListBucketResult>"
            )
        if "acme.s3.amazonaws.com" in url:
            return httpx.Response(403, text="<Error><Code>AccessDenied</Code></Error>")
        return httpx.Response(404)

    mod = CloudSecretExposureModule()
    findings = await mod.run(
        "acme.io",
        {
            "investigation_id": "inv-cloud-1",
            "cloud_scanner_transport": httpx.MockTransport(_handler),
        },
    )
    assert len(findings) == 1
    f = findings[0]
    assert f["status"] == "found"
    assert f["data"]["public_listable_buckets"] == 1
    assert len(f["data"]["code_exposures"]) == 1
    assert fake_stripe not in json.dumps(f)


@pytest.mark.asyncio
async def test_visual_osint_phash_clustering_and_api(monkeypatch: pytest.MonkeyPatch) -> None:
    async def _noop_validate(_url: str) -> None:
        return None

    monkeypatch.setattr(
        "opentrace.core.visual_osint.validate_safe_url_async",
        _noop_validate,
    )

    img_a_64 = _make_png_bytes("a", (64, 64))
    # Simulate platform avatar resize & JPEG recompression
    buf_recomp = io.BytesIO()
    with Image.open(io.BytesIO(img_a_64)) as base_img:
        base_img.resize((96, 96), Image.Resampling.BILINEAR).save(
            buf_recomp, format="JPEG", quality=80
        )
    img_a_96 = buf_recomp.getvalue()
    img_b_64 = _make_png_bytes("b", (64, 64))

    h_a1 = compute_dhash_from_bytes(img_a_64)
    h_a2 = compute_dhash_from_bytes(img_a_96)
    h_b = compute_dhash_from_bytes(img_b_64)

    assert hamming_distance(h_a1, h_a2) <= 4
    assert hamming_distance(h_a1, h_b) > 8

    fake_stripe = "sk_" + "live_51TestSecretTokenValue12345"

    def _handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "github.png" in url:
            return httpx.Response(200, content=img_a_64)
        if "gitlab.png" in url:
            return httpx.Response(200, content=img_a_96)
        if "other.png" in url:
            return httpx.Response(200, content=img_b_64)
        return httpx.Response(404)

    clustered = await cluster_remote_avatars(
        [
            {"platform": "GitHub", "url": "https://avatars.example/github.png"},
            {"platform": "GitLab", "url": "https://avatars.example/gitlab.png"},
            {"platform": "Reddit", "url": "https://avatars.example/other.png"},
        ],
        transport=httpx.MockTransport(_handler),
    )
    assert clustered["analyzed_count"] == 3
    assert clustered["cluster_count"] == 2
    assert clustered["cross_platform_matches"] == 1

    # Sync helpers & API endpoints
    links = build_reverse_image_links("https://avatars.example/github.png")
    assert "yandex.com/images/search" in links["yandex_images"]
    assert "lens.google.com" in links["google_lens"]

    local_clusters = cluster_avatar_hashes(
        [
            {"platform": "GitHub", "url": "https://a", "dhash": h_a1},
            {"platform": "GitLab", "url": "https://b", "dhash": h_a2},
        ]
    )
    assert local_clusters[0]["member_count"] == 2

    meta = extract_visual_metadata_from_bytes(img_a_64)
    assert meta["width"] == 64
    assert meta["dhash"] == h_a1

    reg = get_default_registry()
    assert reg.get("security.infostealer_intel") is not None
    assert reg.get("security.cloud_secret_scanner") is not None

    client = TestClient(app)
    resp = client.post(
        "/api/v1/analytics/image-inspect",
        files={"file": ("avatar.png", img_a_64, "image/png")},
    )
    assert resp.status_code == 200
    assert resp.json()["dhash"] == h_a1

    rev = client.post(
        "/api/v1/analytics/reverse-image-search",
        json={"image_url": "https://avatars.example/github.png", "run_serpapi": False},
    )
    assert rev.status_code == 200
    assert "yandex_images" in rev.json()["reverse_search_links"]
