"""Visual OSINT: Perceptual Hashing (dHash/aHash), Avatar Clustering, Reverse Image Links, and Optional OCR."""

from __future__ import annotations

import hashlib
import io
import os
from typing import Any
from urllib.parse import quote

import httpx
from PIL import Image, ImageOps

from opentrace.core.ssrf import create_safe_client, validate_safe_url_async


def _to_grayscale_pixels(image_bytes: bytes, width: int, height: int) -> list[int]:
    with Image.open(io.BytesIO(image_bytes)) as img:
        gray = ImageOps.grayscale(img.convert("RGB")).resize(
            (width, height), Image.Resampling.LANCZOS
        )
        return list(gray.getdata())


def compute_dhash_from_bytes(image_bytes: bytes, hash_size: int = 8) -> str:
    """Compute a 64-bit perceptual difference hash (dHash) resilient to resize/recompression."""
    pixels = _to_grayscale_pixels(image_bytes, hash_size + 1, hash_size)
    bits = 0
    for row in range(hash_size):
        offset = row * (hash_size + 1)
        for col in range(hash_size):
            bits = (bits << 1) | (1 if pixels[offset + col] > pixels[offset + col + 1] else 0)
    return f"{bits:0{hash_size * hash_size // 4}x}"


def compute_ahash_from_bytes(image_bytes: bytes, hash_size: int = 8) -> str:
    """Compute a 64-bit perceptual average hash (aHash)."""
    pixels = _to_grayscale_pixels(image_bytes, hash_size, hash_size)
    mean = sum(pixels) / len(pixels)
    bits = 0
    for px in pixels:
        bits = (bits << 1) | (1 if px >= mean else 0)
    return f"{bits:0{hash_size * hash_size // 4}x}"


def hamming_distance(hex_a: str, hex_b: str) -> int:
    """Return Hamming distance between two hex perceptual hashes."""
    if not hex_a or not hex_b or len(hex_a) != len(hex_b):
        return 64
    return (int(hex_a, 16) ^ int(hex_b, 16)).bit_count()


def hash_similarity(hex_a: str, hex_b: str) -> float:
    """Return normalized perceptual similarity in [0.0, 1.0]."""
    total_bits = max(1, len(hex_a) * 4)
    dist = hamming_distance(hex_a, hex_b)
    return round(max(0.0, 1.0 - (dist / total_bits)), 4)


def build_reverse_image_links(image_url: str) -> dict[str, str]:
    """Generate safe direct reverse-image search URLs for major visual engines."""
    encoded = quote(image_url.strip(), safe="")
    return {
        "google_lens": f"https://lens.google.com/uploadbyurl?url={encoded}",
        "yandex_images": f"https://yandex.com/images/search?rpt=imageview&url={encoded}",
        "bing_visual": f"https://www.bing.com/images/search?view=detailv2&iss=sbi&q=imgurl:{encoded}",
        "tineye": f"https://tineye.com/search?url={encoded}",
    }


def extract_visual_metadata_from_bytes(image_bytes: bytes) -> dict[str, Any]:
    """Extract perceptual hashes, dimensions, SHA-256, and optional OCR text from an image."""
    sha256 = hashlib.sha256(image_bytes).hexdigest()
    with Image.open(io.BytesIO(image_bytes)) as img:
        fmt = img.format or "UNKNOWN"
        width, height = img.size
        mode = img.mode

    dhash = compute_dhash_from_bytes(image_bytes)
    ahash = compute_ahash_from_bytes(image_bytes)

    ocr_text = ""
    ocr_engine = "unavailable"
    try:
        import pytesseract  # type: ignore[import-not-found]

        with Image.open(io.BytesIO(image_bytes)) as img:
            ocr_text = str(pytesseract.image_to_string(img) or "").strip()[:1000]
            ocr_engine = "tesseract"
    except Exception:
        ocr_engine = "unavailable"

    return {
        "sha256": sha256,
        "dhash": dhash,
        "ahash": ahash,
        "format": fmt,
        "width": width,
        "height": height,
        "mode": mode,
        "ocr_engine": ocr_engine,
        "ocr_text": ocr_text,
    }


def cluster_avatar_hashes(
    items: list[dict[str, Any]], *, max_distance: int = 10
) -> list[dict[str, Any]]:
    """Group avatar items into visual identity clusters by dHash Hamming distance."""
    clusters: list[dict[str, Any]] = []
    for item in items:
        dhash = str(item.get("dhash") or "")
        if not dhash:
            continue
        placed = False
        for cluster in clusters:
            rep_hash = str(cluster["representative_dhash"])
            dist = hamming_distance(rep_hash, dhash)
            if dist <= max_distance:
                sim = hash_similarity(rep_hash, dhash)
                cluster["members"].append({**item, "distance_to_rep": dist, "similarity": sim})
                if item.get("platform") and item["platform"] not in cluster["platforms"]:
                    cluster["platforms"].append(item["platform"])
                placed = True
                break
        if not placed:
            clusters.append(
                {
                    "cluster_id": f"avatar-cluster-{len(clusters) + 1}",
                    "representative_dhash": dhash,
                    "representative_url": item.get("url"),
                    "platforms": [item["platform"]] if item.get("platform") else [],
                    "reverse_search_links": (
                        build_reverse_image_links(str(item["url"])) if item.get("url") else {}
                    ),
                    "members": [{**item, "distance_to_rep": 0, "similarity": 1.0}],
                }
            )

    for cl in clusters:
        cl["member_count"] = len(cl["members"])
    clusters.sort(key=lambda c: c["member_count"], reverse=True)
    return clusters


def collect_avatar_candidates_from_findings(findings: list[dict[str, Any]]) -> list[dict[str, str]]:
    """Collect unique discovered avatar URLs and their source platforms from findings."""
    seen: set[str] = set()
    items: list[dict[str, str]] = []
    for f in findings:
        if f.get("status") not in ("found", "info"):
            continue
        data = f.get("data")
        if not isinstance(data, dict):
            continue
        avatar = data.get("avatar_url")
        if (
            isinstance(avatar, str)
            and avatar.startswith(("http://", "https://"))
            and avatar not in seen
        ):
            seen.add(avatar)
            items.append(
                {
                    "platform": str(f.get("source_name") or f.get("module_id") or "Unknown"),
                    "url": avatar,
                }
            )
    return items[:15]


def summarize_profile_visual_intel(findings: list[dict[str, Any]]) -> dict[str, Any]:
    """Build synchronous visual OSINT summary (discovered avatars + reverse-image links)."""
    candidates = collect_avatar_candidates_from_findings(findings)
    enriched = [
        {
            **c,
            "reverse_search_links": build_reverse_image_links(c["url"]),
        }
        for c in candidates
    ]
    return {
        "avatar_count": len(enriched),
        "avatars": enriched,
        "serpapi_configured": bool(os.environ.get("SERPAPI_API_KEY", "").strip()),
    }


async def cluster_remote_avatars(
    avatar_entries: list[dict[str, str]],
    *,
    max_distance: int = 10,
    transport: httpx.AsyncBaseTransport | None = None,
) -> dict[str, Any]:
    """Download public avatar URLs safely, compute dHash/aHash, and cluster matching identities."""
    hashed_items: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []

    client_kwargs: dict[str, Any] = {
        "timeout": httpx.Timeout(6.0, connect=3.5),
        "follow_redirects": True,
        "headers": {"User-Agent": "OpenTrace-OSINT/1.0"},
    }
    if transport is not None:
        client_kwargs["transport"] = transport

    async with create_safe_client(**client_kwargs) as client:
        for entry in avatar_entries[:12]:
            url = str(entry.get("url") or "").strip()
            plat = str(entry.get("platform") or "Unknown").strip()
            if not url:
                continue
            try:
                await validate_safe_url_async(url)
                resp = await client.get(url)
                if resp.status_code != 200 or not resp.content:
                    errors.append({"url": url, "error": f"HTTP {resp.status_code}"})
                    continue
                meta = extract_visual_metadata_from_bytes(resp.content)
                hashed_items.append(
                    {
                        "platform": plat,
                        "url": url,
                        **meta,
                    }
                )
            except Exception as exc:
                errors.append({"url": url, "error": str(exc)[:120]})

    clusters = cluster_avatar_hashes(hashed_items, max_distance=max_distance)
    return {
        "analyzed_count": len(hashed_items),
        "cluster_count": len(clusters),
        "cross_platform_matches": sum(1 for c in clusters if c["member_count"] > 1),
        "clusters": clusters,
        "errors": errors,
    }


async def serpapi_reverse_image_search(
    image_url: str,
    *,
    transport: httpx.AsyncBaseTransport | None = None,
) -> dict[str, Any]:
    """Run optional BYOK SerpAPI Google Lens reverse-image lookup for a public image URL."""
    key = os.environ.get("SERPAPI_API_KEY", "").strip()
    if not key:
        return {"configured": False, "visual_matches": []}

    api_url = f"https://serpapi.com/search.json?engine=google_lens&url={quote(image_url, safe='')}&api_key={quote(key, safe='')}"
    await validate_safe_url_async(api_url)
    client_kwargs: dict[str, Any] = {"timeout": httpx.Timeout(8.0, connect=4.0)}
    if transport is not None:
        client_kwargs["transport"] = transport
    async with create_safe_client(**client_kwargs) as client:
        resp = await client.get(api_url)
        if resp.status_code != 200:
            return {"configured": True, "status_code": resp.status_code, "visual_matches": []}
        data = resp.json()
        matches = data.get("visual_matches") if isinstance(data, dict) else []
        cleaned = [
            {
                "title": m.get("title"),
                "source": m.get("source"),
                "link": m.get("link"),
                "thumbnail": m.get("thumbnail"),
            }
            for m in (matches or [])[:12]
            if isinstance(m, dict)
        ]
        return {"configured": True, "visual_matches": cleaned}
