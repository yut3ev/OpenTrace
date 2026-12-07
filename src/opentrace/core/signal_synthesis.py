"""Signal-to-Noise Scoring & Executive Intelligence Synthesis Engine."""

from __future__ import annotations

from typing import Any

_NOISE_TITLE_PREFIXES = (
    "no public ",
    "no ",
    "direct non-alias",
    "messaging deep-links",
    "multi-format phone dorks",
    "public payment & business contact pivots",
    "hlr/mnp porting status",
)

_RISK_FINDING_TYPES = frozenset(
    {
        "infostealer_breach_metadata",
        "cloud_secret_exposure",
        "phone_exposure_timeline",
        "ransomware_leak",
        "sanctions_hit",
        "paste_leak",
    }
)


def score_finding_signal(finding: dict[str, Any]) -> dict[str, Any]:
    """Compute a deterministic 0-100 signal score and tier (critical/high/medium/low/noise)."""
    status = str(finding.get("status") or "").lower()
    verif = str(finding.get("verification_status") or "").lower()
    conf = str(finding.get("confidence") or "").lower()
    title = str(finding.get("title") or "").strip()
    title_low = title.lower()
    ftype = str(finding.get("finding_type") or "").lower()
    raw_data = finding.get("data")
    data: dict[str, Any] = raw_data if isinstance(raw_data, dict) else {}

    # Hard noise classification for negative/error/empty stub records
    if status in ("not_found", "error", "skipped", "rate_limited", "timeout"):
        return {"score": 5, "tier": "noise", "is_noise": True}

    if status == "info" and any(title_low.startswith(p) for p in _NOISE_TITLE_PREFIXES):
        return {"score": 12, "tier": "noise", "is_noise": True}

    score = 0
    if status == "found":
        score += 45
    elif status == "info":
        score += 20

    if verif in ("verified", "confirmed"):
        score += 20
    elif verif == "candidate":
        score += 8

    if conf in ("confirmed", "high"):
        score += 18
    elif conf == "medium":
        score += 10
    elif conf == "low":
        score += 3

    # Actionable payload richness boosts
    rich_keys = (
        "avatar_url",
        "bio",
        "created_at",
        "immutable_ids",
        "outbound_links",
        "rel_me_links",
        "same_as_links",
        "co_hosted_external_domains",
        "authors",
        "linked_accounts",
        "commit_emails",
        "discovered_emails",
        "close_circle",
    )
    richness = sum(1 for k in rich_keys if data.get(k))
    score += min(15, richness * 5)

    # Risk/exposure elevation
    is_critical_risk = False
    if ftype == "infostealer_breach_metadata" and (
        (data.get("stealer_count") or 0) > 0 or (data.get("breach_count") or 0) > 0
    ):
        score += 20
        is_critical_risk = True
    elif ftype == "cloud_secret_exposure" and (data.get("high_or_critical_count") or 0) > 0:
        score += 20
        is_critical_risk = True
    elif ftype in _RISK_FINDING_TYPES and status == "found":
        score += 15
        is_critical_risk = True

    score = max(0, min(100, score))

    if is_critical_risk and score >= 75:
        tier = "critical"
    elif score >= 75:
        tier = "high"
    elif score >= 50:
        tier = "medium"
    elif score >= 28:
        tier = "low"
    else:
        tier = "noise"

    return {"score": score, "tier": tier, "is_noise": tier == "noise"}


def build_executive_synthesis(
    findings: list[dict[str, Any]],
    *,
    target_query: str,
    target_type: str,
    handle_age_analysis: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Synthesize golden highlights, risk alerts, identity anchors, and signal-to-noise ratio."""
    counts: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0, "noise": 0}
    scored_rows: list[tuple[int, str, dict[str, Any]]] = []
    risk_alerts: list[dict[str, str]] = []

    anchor_emails: set[str] = set()
    anchor_phones: set[str] = set()
    anchor_domains: set[str] = set()
    anchor_ids: set[str] = set()

    for f in findings:
        s = score_finding_signal(f)
        tier = str(s["tier"])
        score = int(s["score"])
        counts[tier] = counts.get(tier, 0) + 1
        scored_rows.append((score, tier, f))

        raw_data = f.get("data")
        data: dict[str, Any] = raw_data if isinstance(raw_data, dict) else {}
        if tier == "critical":
            risk_alerts.append(
                {
                    "severity": "critical",
                    "source": str(f.get("source_name") or f.get("module_id") or "Security"),
                    "title": str(f.get("title") or "Exposure Detected"),
                    "detail": str(f.get("evidence") or "")[:180],
                }
            )

        # Extract verified/high-signal identity anchors only
        if tier in ("critical", "high", "medium"):
            for k in ("email", "canonical_email", "proton_email"):
                v = data.get(k)
                if isinstance(v, str) and "@" in v and "noreply" not in v.lower():
                    anchor_emails.add(v.strip().lower())
            for lk in ("discovered_emails", "linked_emails", "emails", "commit_emails"):
                for item in data.get(lk) or []:
                    em = item.get("email") if isinstance(item, dict) else item
                    if isinstance(em, str) and "@" in em and "noreply" not in em.lower():
                        anchor_emails.add(em.strip().lower())

            for pk in ("phone", "e164"):
                pv = data.get(pk)
                if isinstance(pv, str) and len(pv) >= 8:
                    anchor_phones.add(pv.strip())
            for lpk in ("discovered_phones", "phones"):
                for pv in data.get(lpk) or []:
                    if isinstance(pv, str) and len(pv) >= 8:
                        anchor_phones.add(pv.strip())

            for dk in ("domain", "apex_domain"):
                dv = data.get(dk)
                if isinstance(dv, str) and "." in dv:
                    anchor_domains.add(dv.strip().lower())
            for ext_d in (data.get("co_hosted_external_domains") or [])[:5]:
                if isinstance(ext_d, str) and "." in ext_d:
                    anchor_domains.add(ext_d.strip().lower())

            for rec in data.get("immutable_ids") or []:
                if isinstance(rec, dict) and rec.get("platform") and rec.get("immutable_id"):
                    anchor_ids.add(f"{rec['platform']}:{rec['immutable_id']}")

    if handle_age_analysis:
        for sq in handle_age_analysis.get("squatting_alerts") or []:
            if isinstance(sq, dict):
                risk_alerts.append(
                    {
                        "severity": "medium",
                        "source": "Handle Age Detector",
                        "title": f"Potential Handle Squatting ({sq.get('platform')})",
                        "detail": str(sq.get("reason") or ""),
                    }
                )

    scored_rows.sort(key=lambda item: item[0], reverse=True)
    top_highlights: list[dict[str, Any]] = []
    seen_titles: set[str] = set()
    for score, tier, f in scored_rows:
        if tier == "noise":
            continue
        title = str(f.get("title") or f.get("source_name") or "Finding").strip()
        dedup_key = f"{f.get('source_name')}:{title}".lower()
        if dedup_key in seen_titles:
            continue
        seen_titles.add(dedup_key)
        raw_hl = f.get("data")
        hl_data: dict[str, Any] = raw_hl if isinstance(raw_hl, dict) else {}
        top_highlights.append(
            {
                "finding_id": f.get("id"),
                "score": score,
                "tier": tier,
                "title": title,
                "source_name": str(f.get("source_name") or f.get("module_id") or ""),
                "url": hl_data.get("profile_url")
                or f.get("public_evidence_url")
                or f.get("source_url"),
                "summary": str(f.get("evidence") or "")[:180],
                "pivot_depth": int(hl_data.get("pivot_depth") or 0),
            }
        )
        if len(top_highlights) >= 8:
            break

    total = len(findings)
    actionable = counts["critical"] + counts["high"] + counts["medium"]
    snr_pct = round((actionable / total) * 100.0, 1) if total > 0 else 0.0

    return {
        "target_query": target_query,
        "target_type": target_type,
        "total_findings": total,
        "actionable_signals": actionable,
        "noise_suppressed": counts["noise"] + counts["low"],
        "signal_to_noise_pct": snr_pct,
        "counts": counts,
        "risk_alerts": risk_alerts[:8],
        "top_highlights": top_highlights,
        "identity_anchors": {
            "emails": sorted(anchor_emails)[:10],
            "phones": sorted(anchor_phones)[:10],
            "domains": sorted(anchor_domains)[:10],
            "immutable_ids": sorted(anchor_ids)[:10],
        },
    }
