"""Behavioral 24x7 Activity Heatmap, Timezone Estimation, and Temporal Correlation."""

from __future__ import annotations

import math
from datetime import UTC, datetime
from typing import Any

DAY_LABELS: tuple[str, ...] = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")


def _parse_iso_or_epoch(val: Any) -> datetime | None:
    if isinstance(val, datetime):
        return val if val.tzinfo else val.replace(tzinfo=UTC)
    if isinstance(val, (int, float)) and val > 946_684_800:  # >= year 2000
        try:
            return datetime.fromtimestamp(float(val), tz=UTC)
        except Exception:
            return None
    if isinstance(val, str):
        s = val.strip()
        if not s or len(s) < 8:
            return None
        if s.isdigit():
            return _parse_iso_or_epoch(int(s))
        try:
            dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
            return dt if dt.tzinfo else dt.replace(tzinfo=UTC)
        except Exception:
            return None
    return None


def _extract_timestamps_from_finding(
    finding: dict[str, Any],
) -> tuple[str, list[datetime], list[int]]:
    """Extract genuine source timestamps and explicit hourly weights from a finding."""
    platform = str(finding.get("source_name") or finding.get("module_id") or "Unknown")
    data = finding.get("data")
    if not isinstance(data, dict):
        return platform, [], []

    dts: list[datetime] = []
    hour_counts: list[int] = [0] * 24

    # 1. Explicit GitLeak heatmap buckets (`hour`, `count`)
    heatmap = data.get("activity_heatmap")
    if isinstance(heatmap, dict):
        hm_rows = heatmap.get("heatmapData") or heatmap.get("hours")
        if isinstance(hm_rows, list):
            for row in hm_rows:
                if isinstance(row, dict) and isinstance(row.get("hour"), int):
                    h = row["hour"] % 24
                    cnt = int(row.get("count") or 0)
                    if cnt > 0:
                        hour_counts[h] += cnt

    # 2. Explicit timestamp fields / arrays (never fabrication from collection observed_at)
    for ts_key in (
        "created_at",
        "updated_at",
        "created_utc",
        "last_activity_on",
        "last_seen",
        "date",
    ):
        dt = _parse_iso_or_epoch(data.get(ts_key))
        if dt is not None:
            dts.append(dt)

    for arr_key in ("posts", "messages", "comments", "commits", "recent_items", "timeline_events"):
        arr = data.get(arr_key)
        if isinstance(arr, list):
            for item in arr[:200]:
                if isinstance(item, dict):
                    for k in ("created_at", "timestamp", "date", "published_at", "time"):
                        dt = _parse_iso_or_epoch(item.get(k))
                        if dt is not None:
                            dts.append(dt)
                            break

    # Normalize platform name nicely
    if finding.get("module_id") == "username.gitleak" or platform == "GitLeak":
        platform = "GitHub (GitLeak)"

    return platform, dts, hour_counts


def estimate_timezone_from_histogram(hour_counts: list[int]) -> dict[str, Any] | None:
    """Estimate probable UTC offset via circular 7-hour sleep-trough detection."""
    total = sum(hour_counts)
    if total < 4:
        return None

    # Find 7 consecutive hours with minimum total activity (assumed typical 00:00..07:00 sleep window)
    best_start = 0
    best_sleep_sum = sum(hour_counts[:7])
    for start in range(1, 24):
        window_sum = sum(hour_counts[(start + offset) % 24] for offset in range(7))
        if window_sum < best_sleep_sum:
            best_sleep_sum = window_sum
            best_start = start

    # Sleep center ~03:30 UTC+offset -> offset = (3.5 - sleep_center_utc)
    sleep_center_utc = (best_start + 3.0) % 24.0
    offset_raw = round(3.5 - sleep_center_utc)
    if offset_raw > 12:
        offset_raw -= 24
    if offset_raw < -12:
        offset_raw += 24

    sign = "+" if offset_raw >= 0 else ""
    sleep_end = (best_start + 7) % 24
    active_start = sleep_end
    active_end = best_start

    conf = "high" if total >= 25 else "medium" if total >= 10 else "low"
    return {
        "inferred_utc_offset_hours": offset_raw,
        "utc_offset_label": f"UTC{sign}{offset_raw}",
        "sleep_trough_utc": f"{best_start:02d}:00–{sleep_end:02d}:00 UTC",
        "active_window_utc": f"{active_start:02d}:00–{active_end:02d}:00 UTC",
        "sample_events": total,
        "sleep_window_ratio": round(best_sleep_sum / max(1, total), 3),
        "confidence": conf,
        "is_inferred": True,
    }


def cosine_similarity_24h(vec_a: list[int], vec_b: list[int]) -> float:
    """Compute normalized cosine similarity across two 24-hour activity vectors."""
    num = sum(a * b for a, b in zip(vec_a, vec_b, strict=False))
    norm_a = math.sqrt(sum(a * a for a in vec_a))
    norm_b = math.sqrt(sum(b * b for b in vec_b))
    if norm_a == 0.0 or norm_b == 0.0:
        return 0.0
    return round(num / (norm_a * norm_b), 4)


def build_behavioral_analytics(findings: list[dict[str, Any]]) -> dict[str, Any]:
    """Build 24x7 UTC heatmap, timezone estimation, and cross-platform temporal correlations."""
    matrix_7x24: list[list[int]] = [[0] * 24 for _ in range(7)]
    total_hour_hist: list[int] = [0] * 24
    per_platform_hist: dict[str, list[int]] = {}
    timestamp_events_count = 0

    for f in findings:
        if f.get("status") not in ("found", "info"):
            continue
        plat, dts, explicit_hours = _extract_timestamps_from_finding(f)
        p_hist = per_platform_hist.setdefault(plat, [0] * 24)

        for dt in dts:
            utc_dt = dt.astimezone(UTC)
            wd = utc_dt.weekday()  # 0=Mon .. 6=Sun
            hr = utc_dt.hour
            matrix_7x24[wd][hr] += 1
            total_hour_hist[hr] += 1
            p_hist[hr] += 1
            timestamp_events_count += 1

        # Add GitLeak hour counts directly (distribute evenly into overall hour histogram)
        for h, cnt in enumerate(explicit_hours):
            if cnt > 0:
                total_hour_hist[h] += cnt
                p_hist[h] += cnt
                # Also project evenly across weekdays if no day-of-week timestamps exist on this item
                if not dts:
                    for wd in range(5):
                        matrix_7x24[wd][h] += (
                            max(1, cnt // 5) if cnt >= 5 else (1 if wd == 0 else 0)
                        )
                timestamp_events_count += cnt

    tz_est = estimate_timezone_from_histogram(total_hour_hist)
    active_platforms_raw: list[tuple[str, int, list[int]]] = [
        (plat, sum(vec), vec) for plat, vec in per_platform_hist.items() if sum(vec) > 0
    ]
    active_platforms_raw.sort(key=lambda item: item[1], reverse=True)
    active_platforms: list[dict[str, Any]] = [
        {"platform": plat, "events": total_cnt, "hourly": vec}
        for plat, total_cnt, vec in active_platforms_raw
    ]

    # Pairwise temporal schedule comparison across platforms with >= 3 events
    comparable = [(plat, vec) for plat, total_cnt, vec in active_platforms_raw if total_cnt >= 3]
    pairwise: list[dict[str, Any]] = []
    for i in range(len(comparable)):
        for j in range(i + 1, len(comparable)):
            plat_a, vec_a = comparable[i]
            plat_b, vec_b = comparable[j]
            sim = cosine_similarity_24h(vec_a, vec_b)
            pairwise.append(
                {
                    "platform_a": plat_a,
                    "platform_b": plat_b,
                    "cosine_similarity": sim,
                    "interpretation": (
                        "Strong shared circadian rhythm"
                        if sim >= 0.72
                        else "Moderate schedule overlap"
                        if sim >= 0.45
                        else "Divergent activity hours"
                    ),
                }
            )

    peak_hour = (
        max(range(24), key=lambda h: total_hour_hist[h]) if sum(total_hour_hist) > 0 else None
    )

    return {
        "has_sufficient_data": sum(total_hour_hist) >= 4,
        "total_events": sum(total_hour_hist),
        "raw_timestamp_events": timestamp_events_count,
        "peak_hour_utc": peak_hour,
        "hour_histogram_utc": total_hour_hist,
        "matrix_7x24": [{"day": DAY_LABELS[d], "hours": matrix_7x24[d]} for d in range(7)],
        "timezone_estimation": tz_est,
        "platform_breakdown": active_platforms[:10],
        "cross_platform_temporal_correlations": pairwise,
    }
