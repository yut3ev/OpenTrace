"""Perceptual difference hash (dHash) avatar matching across discovered social platforms."""

from __future__ import annotations

import asyncio
import io
from typing import Any

import httpx
from PIL import Image

from opentrace.config import get_settings
from opentrace.core.ssrf import create_safe_client, validate_safe_url

_MAX_IMAGE_BYTES = 1_500_000


def compute_dhash_from_bytes(image_bytes: bytes) -> int | None:
    """Compute a 64-bit difference hash (dHash) from raw image bytes using Pillow."""
    try:
        with Image.open(io.BytesIO(image_bytes)) as img:
            gray = img.convert("L").resize((9, 8), Image.Resampling.LANCZOS)
            pixels = list(gray.getdata())
        bits = 0
        for row in range(8):
            offset = row * 9
            for col in range(8):
                bits = (bits << 1) | (1 if pixels[offset + col] > pixels[offset + col + 1] else 0)
        return bits
    except Exception:
        return None


def hamming_distance(a: int, b: int) -> int:
    """Return Hamming distance between two 64-bit integers."""
    return (a ^ b).bit_count()


async def _fetch_avatar_dhash(
    client: httpx.AsyncClient, platform: str, url: str
) -> tuple[str, str, int | None]:
    try:
        validate_safe_url(url)
        res = await client.get(url)
        if res.status_code != 200 or len(res.content) > _MAX_IMAGE_BYTES:
            return platform, url, None
        return platform, url, compute_dhash_from_bytes(res.content)
    except Exception:
        return platform, url, None


async def correlate_avatars_by_phash(
    avatar_entries: list[tuple[str, str]],
    max_avatars: int = 8,
    max_distance: int = 6,
) -> list[dict[str, Any]]:
    """Download up to `max_avatars` distinct platform avatars and find perceptual matches."""
    deduped: list[tuple[str, str]] = []
    seen: set[str] = set()
    for platform, url in avatar_entries:
        if not url or not url.startswith(("http://", "https://")):
            continue
        key = f"{platform.lower()}|{url}"
        if key in seen:
            continue
        seen.add(key)
        deduped.append((platform, url))
        if len(deduped) >= max_avatars:
            break

    if len(deduped) < 2:
        return []

    headers = {"User-Agent": get_settings().user_agent}
    async with create_safe_client(
        timeout=httpx.Timeout(4.5, connect=2.5),
        headers=headers,
    ) as client:
        hashed = await asyncio.gather(
            *(_fetch_avatar_dhash(client, plat, u) for plat, u in deduped)
        )

    valid = [(plat, u, h) for plat, u, h in hashed if h is not None]
    correlations: list[dict[str, Any]] = []
    for i in range(len(valid)):
        p1, u1, h1 = valid[i]
        for j in range(i + 1, len(valid)):
            p2, u2, h2 = valid[j]
            if p1.lower() == p2.lower():
                continue
            dist = hamming_distance(h1, h2)
            if dist <= max_distance:
                correlations.append(
                    {
                        "relationship_type": "shared_avatar_phash",
                        "source_a": p1,
                        "source_b": p2,
                        "basis": f"Perceptual avatar match (dHash distance {dist}/64)",
                        "confidence": "high" if dist <= 2 else "medium",
                        "dhash_hex": f"{h1:016x}",
                        "url_a": u1,
                        "url_b": u2,
                    }
                )
    return correlations
