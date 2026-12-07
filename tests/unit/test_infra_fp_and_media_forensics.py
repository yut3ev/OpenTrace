"""Unit tests for Deep Infrastructure Fingerprinting (#5) and Advanced Media Forensics Lab (#7)."""

from __future__ import annotations

import io
import random

import httpx
import pytest
from fastapi.testclient import TestClient
from PIL import Image

from opentrace.api.app import app
from opentrace.core.correlation import build_edges, extract_entities
from opentrace.core.media_forensics import (
    analyze_jpeg_quantization,
    analyze_media_forensics,
    cross_check_exif_chronolocation,
    detect_copy_move_blocks,
)
from opentrace.modules.registry import get_default_registry
from opentrace.modules.web.infra_fingerprint import (
    WebInfraFingerprintModule,
    compute_http_surface_fingerprint,
    compute_shodan_favicon_hash,
    mmh3_32_signed,
)


def _make_jpeg_bytes(quality: int = 80, cloned: bool = False, bright: bool = True) -> bytes:
    rng = random.Random(42)
    img = Image.new("RGB", (160, 160), (220, 220, 220) if bright else (8, 8, 8))
    px = img.load()
    assert px is not None
    # Paint a textured 40x40 patch at (16, 16)
    for y in range(16, 56):
        for x in range(16, 56):
            val = rng.randint(10, 245)
            px[x, y] = (val, (val * 2) % 255, (255 - val))
    if cloned:
        # Copy-move identical textured 40x40 patch to (96, 88)
        for y in range(40):
            for x in range(40):
                px[96 + x, 88 + y] = px[16 + x, 16 + y]
    buf = io.BytesIO()
    img.save(buf, format="JPEG", quality=quality)
    return buf.getvalue()


def test_mmh3_and_infra_fingerprint_helpers() -> None:
    # Known MurmurHash3 32-bit signed test vector for b"hello" (seed=0) == 613153351
    assert mmh3_32_signed(b"hello") == 613153351
    assert mmh3_32_signed(b"") == 0

    fav = compute_shodan_favicon_hash(b"\x00\x00\x01\x00fake-ico-payload")
    assert isinstance(fav["mmh3"], int)
    assert "http.favicon.hash:" in fav["pivot_links"]["shodan"]
    assert "services.http.response.favicons.md5_hash:" in fav["pivot_links"]["censys"]

    http_fp = compute_http_surface_fingerprint(
        b"<html><head><title>Acme Portal</title></head><body>Hi</body></html>",
        {"Server": "nginx/1.25", "X-Powered-By": "FastAPI"},
    )
    assert http_fp["title"] == "Acme Portal"
    assert http_fp["server"] == "nginx/1.25"
    assert len(http_fp["header_fingerprint"]) == 24


@pytest.mark.asyncio
async def test_web_infra_fingerprint_module_and_graph(monkeypatch: pytest.MonkeyPatch) -> None:
    async def _noop(_u: str) -> None:
        return None

    monkeypatch.setattr("opentrace.modules.web.infra_fingerprint.validate_safe_url_async", _noop)
    monkeypatch.setenv("SHODAN_API_KEY", "shodan-test-key")

    def _handler(req: httpx.Request) -> httpx.Response:
        u = str(req.url)
        if u == "https://acme.test/":
            return httpx.Response(
                200,
                text='<html><head><title>Acme</title><link rel="icon" href="/favicon.ico"></head></html>',
                headers={"Server": "cloudflare"},
            )
        if u.endswith("/favicon.ico"):
            return httpx.Response(200, content=b"\x00\x00\x01\x00acme-icon-bytes")
        if "api.shodan.io/shodan/host/search" in u:
            return httpx.Response(
                200,
                json={"matches": [{"ip_str": "203.0.113.10"}, {"ip_str": "203.0.113.25"}]},
            )
        return httpx.Response(404)

    mod = WebInfraFingerprintModule()
    findings = await mod.run(
        "acme.test",
        {
            "infra_fp_transport": httpx.MockTransport(_handler),
            "tls_probe_mock": {
                "tls_version": "TLSv1.3",
                "cipher_suite": "TLS_AES_256_GCM_SHA384",
                "alpn": "h2",
                "cert_sha256": "abc123",
                "tls_stack_fingerprint": "deadbeef1234",
            },
        },
    )
    assert findings[0]["status"] == "found"
    assert findings[0]["data"]["favicon"]["mmh3"] is not None
    assert "203.0.113.10" in findings[0]["data"]["shodan_co_hosted_ips"]
    assert findings[0]["data"]["tls_fingerprint"]["tls_version"] == "TLSv1.3"

    entities = extract_entities(findings)
    edges = build_edges(entities, findings)
    assert any(e.relation == "shared_favicon_infrastructure" for e in edges)
    assert get_default_registry().get("web.infra_deep_fingerprint") is not None


def test_media_forensics_jpeg_copymove_solar_and_api() -> None:
    clean_jpg = _make_jpeg_bytes(quality=80, cloned=False, bright=True)
    cloned_jpg = _make_jpeg_bytes(quality=95, cloned=True, bright=True)

    q_info = analyze_jpeg_quantization(clean_jpg)
    assert q_info["has_quantization_tables"] is True
    assert q_info["likely_origin"] == "social_or_messaging_recompressed"

    cm_clean = detect_copy_move_blocks(clean_jpg)
    assert cm_clean["clone_suspected"] is False

    cm_cloned = detect_copy_move_blocks(cloned_jpg)
    assert cm_cloned["clone_suspected"] is True
    assert cm_cloned["matched_block_pairs"] >= 6

    # Solar contradiction: bright daylight image claiming midnight UTC in Cairo
    contradiction = cross_check_exif_chronolocation(
        clean_jpg,
        {"latitude": 30.0444, "longitude": 31.2357, "timestamp_utc": "2025-06-21T22:00:00+00:00"},
    )
    assert contradiction["consistent"] is False
    assert len(contradiction["anomalies"]) == 1

    # Full pipeline & FastAPI endpoint
    report = analyze_media_forensics(cloned_jpg)
    assert report["authenticity_verdict"] in {"high_tamper_risk", "review_recommended"}
    assert report["copy_move"]["clone_suspected"] is True

    client = TestClient(app)
    resp = client.post(
        "/api/v1/geoint/media-forensics",
        files={"file": ("suspect.jpg", cloned_jpg, "image/jpeg")},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["copy_move"]["clone_suspected"] is True
    assert body["jpeg_quantization"]["has_quantization_tables"] is True
