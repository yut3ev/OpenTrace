"""Advanced Media Forensics Lab: JPEG Quantization, Copy-Move Clone Detection & EXIF-Solar Cross-Check."""

from __future__ import annotations

import io
import math
from collections import Counter, defaultdict
from datetime import UTC, datetime
from typing import Any

from PIL import Image, ImageOps

from opentrace.core.ela import compute_ela, compute_sun_position
from opentrace.core.exif_engine import ExifEngine
from opentrace.core.visual_osint import extract_visual_metadata_from_bytes

_EDITOR_MARKERS: tuple[tuple[str, str], ...] = (
    ("adobe photoshop", "Adobe Photoshop"),
    ("photoshop", "Adobe Photoshop"),
    ("canva", "Canva"),
    ("gimp", "GIMP"),
    ("figma", "Figma"),
    ("lightroom", "Adobe Lightroom"),
    ("snapseed", "Snapseed"),
    ("picsart", "PicsArt"),
)

_AI_MARKERS: tuple[tuple[str, str], ...] = (
    ("c2pa", "C2PA Content Credentials"),
    ("midjourney", "Midjourney"),
    ("dall-e", "DALL-E"),
    ("stable diffusion", "Stable Diffusion"),
    ("adobe firefly", "Adobe Firefly"),
    ("trainedalgorithmicmedia", "AI-Generated (IPTC/C2PA)"),
)


def _estimate_jpeg_quality(luma_table: list[int]) -> int:
    """Estimate JPEG quality (1-100) from the standard 64-entry luminance quantization table."""
    if not luma_table:
        return 0
    avg = sum(luma_table) / len(luma_table)
    if avg <= 2.0:
        return 99
    if avg <= 6.0:
        return 95
    if avg <= 12.0:
        return 90
    if avg <= 20.0:
        return 85
    if avg <= 30.0:
        return 80
    if avg <= 42.0:
        return 75
    if avg <= 60.0:
        return 65
    return max(20, int(100 - avg * 0.6))


def analyze_jpeg_quantization(image_bytes: bytes) -> dict[str, Any]:
    """Analyze JPEG quantization tables and embedded software/AI markers to infer processing origin."""
    raw_lower = image_bytes[:131072].decode("latin-1", errors="ignore").lower()
    editors_detected = [label for kw, label in _EDITOR_MARKERS if kw in raw_lower]
    ai_markers_detected = [label for kw, label in _AI_MARKERS if kw in raw_lower]

    with Image.open(io.BytesIO(image_bytes)) as img:
        fmt = (img.format or "UNKNOWN").upper()
        width, height = img.size
        q_tables = getattr(img, "quantization", None) or {}
        has_exif = bool(img.info.get("exif"))

    luma = list(q_tables.get(0, [])) if isinstance(q_tables, dict) else []
    chroma = list(q_tables.get(1, [])) if isinstance(q_tables, dict) else []
    est_quality = _estimate_jpeg_quality(luma) if luma else None

    likely_origin = "unknown"
    signals: list[str] = []

    if ai_markers_detected:
        likely_origin = "ai_or_synthetic_marker"
        signals.append(
            f"Detected synthetic/C2PA metadata markers: {', '.join(ai_markers_detected)}"
        )
    elif editors_detected:
        likely_origin = "edited_in_design_software"
        signals.append(f"Detected editing software signatures: {', '.join(editors_detected)}")
    elif fmt == "JPEG" and est_quality is not None:
        max_dim = max(width, height)
        if not has_exif and 70 <= est_quality <= 86 and max_dim <= 2048:
            likely_origin = "social_or_messaging_recompressed"
            signals.append(
                f"Stripped EXIF + Q~{est_quality} ({width}x{height}) matches WhatsApp/Telegram/Social recompression."
            )
        elif has_exif and est_quality >= 90:
            likely_origin = "original_camera_high_quality"
            signals.append(f"Intact EXIF with high JPEG quality (Q~{est_quality}).")
        else:
            likely_origin = "standard_jpeg_reencoded"
            signals.append(f"JPEG quantization average suggests Q~{est_quality}.")
    else:
        likely_origin = f"non_jpeg_{fmt.lower()}"

    return {
        "format": fmt,
        "dimensions": f"{width}x{height}",
        "has_quantization_tables": bool(luma),
        "estimated_jpeg_quality": est_quality,
        "luma_table_avg": round(sum(luma) / len(luma), 2) if luma else None,
        "chroma_table_avg": round(sum(chroma) / len(chroma), 2) if chroma else None,
        "has_exif_segment": has_exif,
        "editors_detected": sorted(set(editors_detected)),
        "ai_markers_detected": sorted(set(ai_markers_detected)),
        "likely_origin": likely_origin,
        "signals": signals,
    }


def detect_copy_move_blocks(
    image_bytes: bytes,
    *,
    grid_size: int = 160,
    block_size: int = 8,
    stride: int = 4,
    min_distance: float = 20.0,
) -> dict[str, Any]:
    """Detect copy-move cloned regions using shift-vector clustering of textured 8x8 grayscale blocks."""
    with Image.open(io.BytesIO(image_bytes)) as img:
        gray = ImageOps.grayscale(img.convert("RGB")).resize(
            (grid_size, grid_size), Image.Resampling.BILINEAR
        )
        px = list(gray.getdata())

    buckets: dict[tuple[int, ...], list[tuple[int, int]]] = defaultdict(list)

    for y in range(0, grid_size - block_size + 1, stride):
        for x in range(0, grid_size - block_size + 1, stride):
            vals = [
                px[(y + dy) * grid_size + (x + dx)]
                for dy in range(block_size)
                for dx in range(block_size)
            ]
            mean = sum(vals) / 64.0
            var = sum((v - mean) ** 2 for v in vals) / 64.0
            # Skip flat/uniform sky or solid-color backgrounds to prevent false positives
            if var < 220.0:
                continue

            # Downsample 8x8 block to 4x4 quantized mean-subtracted signature
            sig_list: list[int] = []
            for by in range(0, 8, 2):
                for bx in range(0, 8, 2):
                    cell = (
                        vals[by * 8 + bx]
                        + vals[by * 8 + bx + 1]
                        + vals[(by + 1) * 8 + bx]
                        + vals[(by + 1) * 8 + bx + 1]
                    ) / 4.0
                    sig_list.append(int(round((cell - mean) / 10.0)))
            sig = tuple(sig_list)
            if len(buckets[sig]) < 12:
                buckets[sig].append((x, y))

    shift_counts: Counter[tuple[int, int]] = Counter()
    for coords in buckets.values():
        if len(coords) < 2:
            continue
        for i in range(len(coords)):
            x1, y1 = coords[i]
            for j in range(i + 1, len(coords)):
                x2, y2 = coords[j]
                dx, dy = x2 - x1, y2 - y1
                if math.hypot(dx, dy) < min_distance:
                    continue
                if dx < 0 or (dx == 0 and dy < 0):
                    dx, dy = -dx, -dy
                # Quantize shift vector slightly (2px bin) for robustness
                shift_counts[(dx // 2 * 2, dy // 2 * 2)] += 1

    if not shift_counts:
        return {
            "clone_suspected": False,
            "matched_block_pairs": 0,
            "dominant_shift_vector": None,
            "tamper_risk": "low",
        }

    dominant_vec, count = shift_counts.most_common(1)[0]
    if count >= 14:
        risk = "high"
        suspected = True
    elif count >= 6:
        risk = "medium"
        suspected = True
    else:
        risk = "low"
        suspected = False

    return {
        "clone_suspected": suspected,
        "matched_block_pairs": count,
        "dominant_shift_vector": {"dx": dominant_vec[0], "dy": dominant_vec[1]},
        "tamper_risk": risk,
    }


def cross_check_exif_chronolocation(
    image_bytes: bytes, telemetry_dict: dict[str, Any]
) -> dict[str, Any]:
    """Cross-check EXIF GPS & timestamp against solar elevation and image luminance for anomalies."""
    with Image.open(io.BytesIO(image_bytes)) as img:
        gray = ImageOps.grayscale(img.convert("RGB")).resize((64, 64))
        pixels = list(gray.getdata())
        mean_luma = round(sum(pixels) / max(1, len(pixels)), 1)

    lat = telemetry_dict.get("latitude")
    lon = telemetry_dict.get("longitude")
    ts_raw = telemetry_dict.get("timestamp_utc") or telemetry_dict.get("datetime_original")
    anomalies: list[str] = []
    solar: dict[str, Any] | None = None

    dt: datetime | None = None
    if isinstance(ts_raw, str) and ts_raw.strip():
        cleaned_ts = (
            ts_raw.strip().replace(":", "-", 2) if ts_raw.count(":") >= 4 else ts_raw.strip()
        )
        try:
            dt = datetime.fromisoformat(cleaned_ts.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=UTC)
            if dt > datetime.now(UTC):
                anomalies.append("EXIF timestamp is in the future relative to current UTC time.")
        except ValueError:
            dt = None

    if isinstance(lat, (int, float)) and isinstance(lon, (int, float)) and dt is not None:
        solar = compute_sun_position(float(lat), float(lon), dt)
        elev = float(solar["elevation_deg"])
        if elev < -12.0 and mean_luma > 155.0:
            anomalies.append(
                f"Solar contradiction: EXIF claims deep night (sun {elev}°) but image is bright daylight (luma {mean_luma}/255)."
            )
        elif elev > 25.0 and mean_luma < 22.0:
            anomalies.append(
                f"Solar contradiction: EXIF claims high daylight (sun {elev}°) but image is nearly pitch dark (luma {mean_luma}/255)."
            )

    return {
        "mean_luminance_0_255": mean_luma,
        "has_gps_and_timestamp": solar is not None,
        "solar_position": solar,
        "anomalies": anomalies,
        "consistent": len(anomalies) == 0,
    }


def analyze_media_forensics(image_bytes: bytes) -> dict[str, Any]:
    """Run the full Media Forensics Lab pipeline (EXIF, ELA, JPEG Quant, Copy-Move, dHash, EXIF-Solar)."""
    telemetry = ExifEngine.extract_from_bytes(image_bytes).to_dict()
    ela = compute_ela(image_bytes)
    visual = extract_visual_metadata_from_bytes(image_bytes)
    jpeg_quant = analyze_jpeg_quantization(image_bytes)
    copy_move = detect_copy_move_blocks(image_bytes)
    chrono_check = cross_check_exif_chronolocation(image_bytes, telemetry)

    risk_flags: list[str] = []
    if copy_move["clone_suspected"]:
        risk_flags.append(
            f"Copy-Move clone blocks detected ({copy_move['matched_block_pairs']} pairs)"
        )
    if not chrono_check["consistent"]:
        risk_flags.extend(chrono_check["anomalies"])
    if jpeg_quant["ai_markers_detected"]:
        risk_flags.append(f"AI/C2PA markers: {', '.join(jpeg_quant['ai_markers_detected'])}")
    if jpeg_quant["editors_detected"]:
        risk_flags.append(f"Edited in: {', '.join(jpeg_quant['editors_detected'])}")

    if copy_move["tamper_risk"] == "high" or not chrono_check["consistent"]:
        verdict = "high_tamper_risk"
    elif risk_flags:
        verdict = "review_recommended"
    else:
        verdict = "no_strong_tamper_signals"

    return {
        "authenticity_verdict": verdict,
        "risk_flags": risk_flags,
        "telemetry": telemetry,
        "ela": ela,
        "visual_hashes": visual,
        "jpeg_quantization": jpeg_quant,
        "copy_move": copy_move,
        "exif_chronolocation_check": chrono_check,
    }
