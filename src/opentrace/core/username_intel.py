"""Username intelligence analyzers: Handle Age Timeline & Squatting Detector."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any


def _parse_iso_dt(value: Any) -> datetime | None:
    if not value:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=UTC)
    if isinstance(value, (int, float)) and value > 946684800:  # after 2000-01-01
        try:
            return datetime.fromtimestamp(float(value), tz=UTC)
        except Exception:
            return None
    if isinstance(value, str):
        raw = value.strip()
        if not raw:
            return None
        try:
            dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
            return dt if dt.tzinfo else dt.replace(tzinfo=UTC)
        except ValueError:
            return None
    return None


def analyze_handle_age_and_squatting(findings: list[dict[str, Any]]) -> dict[str, Any]:
    """Compare account creation timestamps across platforms to detect handle adoption & squatting."""
    timeline: list[dict[str, Any]] = []
    seen_platforms: set[str] = set()

    for f in findings:
        if f.get("status") not in ("found", "info"):
            continue
        data = f.get("data")
        if not isinstance(data, dict):
            continue
        platform = str(
            data.get("platform") or f.get("source_name") or f.get("module_id") or ""
        ).strip()
        if not platform or platform in seen_platforms:
            continue

        created_dt: datetime | None = None
        for key in ("created_at", "account_created", "joined_at", "created_utc", "registered_at"):
            created_dt = _parse_iso_dt(data.get(key))
            if created_dt is not None:
                break
        if created_dt is None:
            continue

        seen_platforms.add(platform)
        timeline.append(
            {
                "platform": platform,
                "username": data.get("username") or f.get("matched_identifier"),
                "created_at": created_dt.isoformat(),
                "year": created_dt.year,
                "profile_url": data.get("profile_url") or f.get("source_url"),
                "_dt": created_dt,
            }
        )

    timeline.sort(key=lambda item: item["_dt"])

    squatting_alerts: list[dict[str, Any]] = []
    earliest_dt: datetime | None = timeline[0]["_dt"] if timeline else None
    now = datetime.now(UTC)

    if earliest_dt is not None and len(timeline) >= 2:
        for item in timeline[1:]:
            gap_days = (item["_dt"] - earliest_dt).days
            age_days = (now - item["_dt"]).days
            # Flag accounts created > 5 years after the earliest adoption AND relatively young (< 365 days)
            # or extreme multi-year gap (> 7 years) as potential handle-squatting / late impersonation leads
            if (gap_days >= 1825 and age_days <= 365) or gap_days >= 2555:
                squatting_alerts.append(
                    {
                        "platform": item["platform"],
                        "username": item["username"],
                        "created_at": item["created_at"],
                        "gap_years_from_earliest": round(gap_days / 365.25, 1),
                        "account_age_days": max(0, age_days),
                        "risk": "high" if age_days <= 180 else "medium",
                        "reason": (
                            f"Created {round(gap_days / 365.25, 1)} years after earliest handle "
                            f"adoption on {timeline[0]['platform']}."
                        ),
                    }
                )

    clean_timeline = [{k: v for k, v in item.items() if k != "_dt"} for item in timeline]
    span_years = (
        round(((timeline[-1]["_dt"] - timeline[0]["_dt"]).days / 365.25), 2)
        if len(timeline) >= 2
        else 0.0
    )

    return {
        "accounts_with_creation_date": len(clean_timeline),
        "earliest_platform": clean_timeline[0]["platform"] if clean_timeline else None,
        "earliest_created_at": clean_timeline[0]["created_at"] if clean_timeline else None,
        "latest_platform": clean_timeline[-1]["platform"] if clean_timeline else None,
        "latest_created_at": clean_timeline[-1]["created_at"] if clean_timeline else None,
        "adoption_span_years": span_years,
        "timeline": clean_timeline,
        "squatting_alerts": squatting_alerts,
    }
