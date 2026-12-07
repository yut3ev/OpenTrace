"""Defensive OPSEC & Exposure Remediation Engine: Scores digital-footprint exposure and builds a prioritized playbook."""

from __future__ import annotations

from typing import Any


def _grade_from_exposure(score: int) -> tuple[str, str]:
    if score <= 15:
        return "A", "low"
    if score <= 35:
        return "B", "moderate"
    if score <= 55:
        return "C", "elevated"
    if score <= 75:
        return "D", "high"
    return "F", "critical"


def build_opsec_assessment(
    findings: list[dict[str, Any]],
    *,
    target_query: str,
    target_type: str,
    stylometry_analysis: dict[str, Any] | None = None,
    behavioral_analytics: dict[str, Any] | None = None,
    visual_osint: dict[str, Any] | None = None,
    handle_age_analysis: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Audit investigation findings from a defensive OPSEC perspective and produce a numbered remediation plan."""
    issues: list[dict[str, Any]] = []
    cat_points: dict[str, int] = {
        "credentials": 0,
        "infrastructure": 0,
        "identity_linkage": 0,
        "metadata_leaks": 0,
        "behavioral": 0,
    }

    stealer_hits = 0
    breach_hits = 0
    public_buckets = 0
    code_leaks = 0
    commit_emails: set[str] = set()
    doc_authors: set[str] = set()
    doc_sys_users: set[str] = set()
    alias_canonical: list[str] = []
    link_hub_count = 0
    gravatar_links = 0
    immutable_count = 0
    verified_site_contacts = 0

    for f in findings:
        if f.get("status") not in ("found", "info"):
            continue
        ftype = str(f.get("finding_type") or "").lower()
        mid = str(f.get("module_id") or "").lower()
        raw_d = f.get("data")
        data: dict[str, Any] = raw_d if isinstance(raw_d, dict) else {}

        if ftype == "infostealer_breach_metadata":
            stealer_hits += int(data.get("stealer_count") or 0)
            breach_hits += int(data.get("breach_count") or 0)
        elif ftype == "phone_exposure_timeline" and int(data.get("event_count") or 0) > 0:
            breach_hits += int(data.get("event_count") or 0)
        elif ftype == "cloud_secret_exposure":
            public_buckets += int(data.get("public_listable_buckets") or 0)
            code_leaks += len(data.get("code_exposures") or [])
        elif ftype == "domain_document_metadata":
            for a in data.get("authors") or []:
                doc_authors.add(str(a))
            for su in data.get("system_usernames") or []:
                doc_sys_users.add(str(su))
        elif ftype == "email_alias_relay" and data.get("differs_from_canonical"):
            canon = str(data.get("canonical_email") or "")
            if canon:
                alias_canonical.append(canon)
        elif ftype == "link_in_bio_extraction" and f.get("status") == "found":
            link_hub_count += len(data.get("hubs_found") or [])
        elif ftype == "email_gravatar_wkd_pgp":
            gravatar_links += len(data.get("linked_accounts") or [])
        elif ftype == "immutable_user_ids":
            immutable_count += int(data.get("immutable_id_count") or 0)
        elif ftype == "domain_verified_identity_tags":
            verified_site_contacts += len(data.get("emails") or []) + len(data.get("phones") or [])

        # Harvest commit emails from GitHub / GitLeak findings
        if "github" in mid or "gitleak" in mid or ftype == "public_commit_email_candidate":
            for item in data.get("commit_emails") or []:
                em = item.get("email") if isinstance(item, dict) else item
                if isinstance(em, str) and "@" in em and "noreply" not in em.lower():
                    commit_emails.add(em.strip().lower())

    def _add_issue(
        *,
        priority: str,
        category: str,
        weight: int,
        title: str,
        evidence_summary: str,
        action_steps: list[str],
    ) -> None:
        cat_points[category] = min(100, cat_points.get(category, 0) + weight)
        issues.append(
            {
                "priority": priority,
                "category": category,
                "impact_points": weight,
                "title": title,
                "evidence_summary": evidence_summary,
                "action_steps": action_steps,
            }
        )

    # 1. InfoStealer / Breach Exposure (P0)
    if stealer_hits > 0 or breach_hits > 0:
        _add_issue(
            priority="P0",
            category="credentials",
            weight=30 if stealer_hits > 0 else 20,
            title="InfoStealer / Credential Breach Exposure",
            evidence_summary=(
                f"Detected {stealer_hits} stealer-log record(s) and {breach_hits} breach/paste record(s)."
            ),
            action_steps=[
                "Scan endpoints for malware/infostealers on a clean system before rotating credentials.",
                "Rotate passwords on all affected services using unique password-manager secrets.",
                "Revoke active OAuth/session cookies and enforce FIDO2/WebAuthn or TOTP MFA.",
            ],
        )

    # 2. Public Cloud Buckets / Code Secrets (P0)
    if public_buckets > 0 or code_leaks > 0:
        _add_issue(
            priority="P0",
            category="infrastructure",
            weight=28 if public_buckets > 0 else 18,
            title="Public Cloud Storage or Code Secret Exposure",
            evidence_summary=(
                f"Found {public_buckets} public-listable cloud bucket(s) and {code_leaks} public code match(es)."
            ),
            action_steps=[
                "Disable public listing/ACL access on exposed S3/GCP/Azure buckets immediately.",
                "Revoke and rotate any API keys or tokens referenced in public repositories.",
                "Purge sensitive files from git history and enable secret-scanning push protection.",
            ],
        )

    # 3. Public Git Commit Email Leak (P1)
    if commit_emails:
        _add_issue(
            priority="P1",
            category="metadata_leaks",
            weight=16,
            title="Personal/Corporate Email Exposed in Public Git Commits",
            evidence_summary=f"Discovered {len(commit_emails)} non-noreply email(s) in public commit history ({', '.join(sorted(commit_emails)[:3])}).",
            action_steps=[
                "Enable 'Keep my email addresses private' in GitHub/GitLab email settings.",
                "Set local git config user.email to your provider's noreply address.",
                "Use separate git identities for personal vs corporate repositories.",
            ],
        )

    # 4. PDF / DOCX Metadata & Local OS Username Leak (P1)
    if doc_authors or doc_sys_users:
        _add_issue(
            priority="P1",
            category="metadata_leaks",
            weight=15,
            title="Document Metadata Leaks Internal Authors or OS Usernames",
            evidence_summary=(
                f"Public PDF/DOCX files expose {len(doc_authors)} author name(s) and "
                f"{len(doc_sys_users)} local OS username path(s)."
            ),
            action_steps=[
                "Strip metadata (Author, Creator, LastModifiedBy, file paths) with exiftool or MAT2 before publishing documents.",
                "Configure Office/PDF export pipelines to scrub document properties automatically.",
            ],
        )

    # 5. Cross-Platform Avatar Reuse (P1)
    av_count = int((visual_osint or {}).get("avatar_count") or 0)
    if av_count >= 2:
        _add_issue(
            priority="P1",
            category="identity_linkage",
            weight=12,
            title="Cross-Platform Avatar Reuse Enables pHash Identity Linking",
            evidence_summary=f"Collected {av_count} public avatars across platforms that can be clustered via perceptual hashing (dHash).",
            action_steps=[
                "Avoid reusing the same profile photo (even cropped or resized) across compartmentalized accounts.",
                "Audit Gravatar and social hubs to remove legacy profile photos linked to primary emails.",
            ],
        )

    # 6. Gmail Dot-Trick / +Tag Alias De-anonymization (P2)
    if alias_canonical:
        _add_issue(
            priority="P2",
            category="identity_linkage",
            weight=10,
            title="Email +Tag / Gmail Dot-Trick Maps Trivially to Canonical Inbox",
            evidence_summary=f"Alias resolves directly to canonical inbox ({alias_canonical[0]}).",
            action_steps=[
                "Replace +subaddress or Gmail dot-trick aliases with independent relay domains (SimpleLogin, AnonAddy, Duck.com, or Firefox Relay).",
            ],
        )

    # 7. Link-in-Bio / Gravatar / HTML Contact Cross-Leakage (P2)
    if link_hub_count > 0 or gravatar_links > 0 or verified_site_contacts > 0:
        _add_issue(
            priority="P2",
            category="identity_linkage",
            weight=10,
            title="Public Bio Hubs / Gravatar / HTML Tags Cross-Link Accounts",
            evidence_summary=(
                f"Detected {link_hub_count} Link-in-Bio hub(s), {gravatar_links} Gravatar linked account(s), "
                f"and {verified_site_contacts} public HTML/JSON-LD contact(s)."
            ),
            action_steps=[
                "Review Linktree/Carrd/Gravatar profiles and remove personal emails, phones, or unintended cross-links.",
                "Use role-based contact addresses (e.g. contact@ or security@) in public HTML/JSON-LD instead of personal addresses.",
            ],
        )

    # 8. Circadian Timezone Exposure (P2)
    if behavioral_analytics and behavioral_analytics.get("has_sufficient_data"):
        tz_est = behavioral_analytics.get("timezone_estimation") or {}
        tz_lbl = tz_est.get("utc_offset_label") or "inferred UTC offset"
        _add_issue(
            priority="P2",
            category="behavioral",
            weight=8,
            title="Public Activity Timestamps Reveal Probable Timezone",
            evidence_summary=f"Circadian sleep-trough analysis inferred probable timezone ({tz_lbl}).",
            action_steps=[
                "If timezone privacy is required, batch/schedule public commits and posts rather than publishing in real time.",
            ],
        )

    # 9. Linguistic Stylometry Linkage (P2)
    high_sty = [
        c
        for c in ((stylometry_analysis or {}).get("pairwise_comparisons") or [])
        if isinstance(c, dict) and float(c.get("composite_similarity") or 0.0) >= 0.55
    ]
    if high_sty:
        _add_issue(
            priority="P2",
            category="behavioral",
            weight=8,
            title="High Linguistic Stylometry Similarity Across Platforms",
            evidence_summary=f"Found {len(high_sty)} cross-platform bio pair(s) with >=55% stylistic similarity.",
            action_steps=[
                "Avoid copy-pasting identical bios, emoji combinations, or taglines across accounts intended to remain separate.",
            ],
        )

    # 10. Immutable User-ID Persistence & Handle Squatting (P3)
    sq_alerts = (handle_age_analysis or {}).get("squatting_alerts") or []
    if immutable_count > 0 or sq_alerts:
        _add_issue(
            priority="P3",
            category="identity_linkage",
            weight=6,
            title="Immutable Platform IDs Persist Across Handle Renames",
            evidence_summary=(
                f"Captured {immutable_count} permanent platform ID(s) and {len(sq_alerts)} handle-squatting alert(s)."
            ),
            action_steps=[
                "Remember that renaming a username on GitHub, Reddit, Bluesky (DID), or Steam does not change the underlying permanent ID.",
                "For full separation, retire legacy accounts rather than renaming them, and monitor lookalike/squatted handles.",
            ],
        )

    priority_rank = {"P0": 0, "P1": 1, "P2": 2, "P3": 3}
    issues.sort(key=lambda item: (priority_rank.get(item["priority"], 9), -item["impact_points"]))

    remediation_plan = [{"step": idx, **item} for idx, item in enumerate(issues, start=1)]

    exposure_score = min(100, sum(item["impact_points"] for item in issues))
    grade, risk_level = _grade_from_exposure(exposure_score)

    return {
        "target_query": target_query,
        "target_type": target_type,
        "exposure_score": exposure_score,
        "opsec_grade": grade,
        "risk_level": risk_level,
        "exposures_detected": len(remediation_plan),
        "category_scores": cat_points,
        "remediation_plan": remediation_plan,
    }
