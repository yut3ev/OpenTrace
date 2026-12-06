"""Error Level Analysis (ELA) tamper indicator & pure-math SunCalc solar geometry."""

from __future__ import annotations

import base64
import io
import math
from datetime import UTC, datetime
from typing import Any

from PIL import Image, ImageChops, ImageEnhance


def compute_ela(image_bytes: bytes, quality: int = 90) -> dict[str, Any]:
    """Compute Error Level Analysis metrics and a compact PNG heatmap preview."""
    try:
        with Image.open(io.BytesIO(image_bytes)) as src:
            rgb = src.convert("RGB")
            rgb.thumbnail((800, 800), Image.Resampling.LANCZOS)
            buf = io.BytesIO()
            rgb.save(buf, format="JPEG", quality=quality)
            buf.seek(0)
            with Image.open(buf) as recomp:
                diff = ImageChops.difference(rgb, recomp)
                extrema = diff.getextrema()
                max_diff = max(
                    int(item[1]) if isinstance(item, tuple) else int(item) for item in extrema
                )
                pixels: list[tuple[int, int, int]] = [
                    (int(p[0]), int(p[1]), int(p[2]))
                    for p in diff.getdata()
                    if isinstance(p, tuple) and len(p) >= 3
                ]
                total_vals = len(pixels) * 3
                mean_diff = sum(r + g + b for r, g, b in pixels) / max(1, total_vals)
                high_count = sum(1 for r, g, b in pixels if max(r, g, b) > 35)
                high_ratio = high_count / max(1, len(pixels))

                scale = 255.0 / max(1, max_diff)
                heatmap = ImageEnhance.Brightness(diff).enhance(min(25.0, scale))
                heatmap.thumbnail((420, 420), Image.Resampling.LANCZOS)
                out_buf = io.BytesIO()
                heatmap.save(out_buf, format="PNG")
                b64 = base64.b64encode(out_buf.getvalue()).decode("ascii")

        if high_ratio > 0.08 or max_diff > 90:
            indicator = "elevated_variance"
        elif mean_diff > 4.0:
            indicator = "moderate_recompression"
        else:
            indicator = "uniform_compression"

        return {
            "available": True,
            "mean_diff": round(mean_diff, 3),
            "max_diff": int(max_diff),
            "high_diff_ratio": round(high_ratio, 4),
            "indicator": indicator,
            "preview_data_url": f"data:image/png;base64,{b64}",
        }
    except Exception as exc:
        return {"available": False, "reason": str(exc)}


def compute_sun_position(
    latitude: float, longitude: float, dt: datetime | None = None
) -> dict[str, Any]:
    """Compute solar azimuth, elevation, and shadow-length-to-object-height ratio."""
    obs = dt or datetime.now(UTC)
    if obs.tzinfo is None:
        obs = obs.replace(tzinfo=UTC)
    else:
        obs = obs.astimezone(UTC)

    # Julian date & solar declination/hour-angle approximation
    jd = obs.timestamp() / 86400.0 + 2440587.5
    d = jd - 2451545.0
    g = math.radians((357.529 + 0.98560028 * d) % 360.0)
    q = (280.459 + 0.98564736 * d) % 360.0
    lam = math.radians((q + 1.915 * math.sin(g) + 0.020 * math.sin(2 * g)) % 360.0)
    eps = math.radians(23.439 - 0.00000036 * d)

    decl = math.asin(math.sin(eps) * math.sin(lam))
    ra = math.atan2(math.cos(eps) * math.sin(lam), math.cos(lam))

    gmst = (18.697374558 + 24.06570982441908 * d) % 24.0
    lmst = math.radians((gmst * 15.0 + longitude) % 360.0)
    ha = lmst - ra

    lat_r = math.radians(latitude)
    sin_alt = math.sin(lat_r) * math.sin(decl) + math.cos(lat_r) * math.cos(decl) * math.cos(ha)
    alt = math.asin(max(-1.0, min(1.0, sin_alt)))

    cos_az = (math.sin(decl) - math.sin(lat_r) * sin_alt) / max(
        1e-9, math.cos(lat_r) * math.cos(alt)
    )
    az = math.acos(max(-1.0, min(1.0, cos_az)))
    if math.sin(ha) > 0:
        az = 2 * math.pi - az

    elev_deg = math.degrees(alt)
    az_deg = math.degrees(az)
    shadow_ratio = round(1.0 / math.tan(alt), 3) if elev_deg > 1.0 else None

    return {
        "timestamp_utc": obs.isoformat(),
        "latitude": latitude,
        "longitude": longitude,
        "elevation_deg": round(elev_deg, 2),
        "azimuth_deg": round(az_deg, 2),
        "shadow_azimuth_deg": round((az_deg + 180.0) % 360.0, 2),
        "shadow_to_height_ratio": shadow_ratio,
        "daylight": elev_deg > 0,
    }
