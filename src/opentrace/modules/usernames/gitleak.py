"""GitLeak GitHub intelligence and public commit-email discovery module."""

from __future__ import annotations

import hashlib
import logging
import uuid
from datetime import UTC, datetime
from typing import Any

import httpx

from opentrace.api.schemas.common import (
    Confidence,
    FindingStatus,
    SourceStatus,
    TargetType,
    VerificationStatus,
)
from opentrace.config import get_settings
from opentrace.core.evidence import compute_evidence_hash
from opentrace.core.ssrf import create_safe_client, validate_safe_url_async
from opentrace.modules.base import ModuleMetadata, OSINTModule

logger = logging.getLogger("opentrace.modules.usernames.gitleak")


def estimate_timezone_from_peak_hour(peak_hour: int | None) -> dict[str, Any] | None:
    """Estimate geographical timezone offset from peak commit activity hour (UTC)."""
    if peak_hour is None or not isinstance(peak_hour, int) or not (0 <= peak_hour <= 23):
        return None

    # Assuming peak coding activity centers around 14:00 (2 PM) local time:
    offset = 14 - peak_hour
    if offset > 12:
        offset -= 24
    elif offset < -12:
        offset += 24

    sign = "+" if offset >= 0 else "-"
    summary = (
        f"UTC{sign}{abs(offset):02d}:00 (Estimated from peak commit hour {peak_hour:02d}:00 UTC)"
    )
    return {
        "estimated_offset_hours": offset,
        "peak_commit_hour_utc": peak_hour,
        "summary": summary,
    }


class GitLeakUsernameModule(OSINTModule):
    """Enriches GitHub intelligence by discovering public commit emails, heatmap, and SSH/GPG keys via GitLeak."""

    _metadata = ModuleMetadata(
        id="username.gitleak",
        name="GitLeak",
        version="1.0.0",
        supported_targets=[TargetType.username],
        source_name="GitLeak",
        source_url="https://gitleak.io/api/v1/users/{username}",
        description="Public commit-email discovery and GitHub activity enrichment via GitLeak API.",
        category="GitHub Intelligence",
        access_type="public_api",
        is_free=True,
        requires_api_key=False,
        timeout=12.0,
        limitations=[
            "Commit author emails do not prove profile ownership.",
            "Rate limited for unauthenticated queries.",
            "Private keys are strictly never retrieved, stored, or processed.",
        ],
    )

    @property
    def metadata(self) -> ModuleMetadata:
        return self._metadata

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        settings = get_settings()
        inv_id = (context or {}).get("investigation_id", "")
        observed_at = datetime.now(UTC)
        fid = str(uuid.uuid4())

        clean_username = target.strip()
        url = f"https://gitleak.io/api/v1/users/{clean_username}"

        base: dict[str, Any] = {
            "id": fid,
            "investigation_id": inv_id,
            "module_id": self.metadata.id,
            "module_version": self.metadata.version,
            "source_id": self.metadata.id,
            "source_name": self.metadata.source_name,
            "target_type": TargetType.username.value,
            "search_type": TargetType.username.value,
            "matched_identifier": clean_username,
            "observed_at": observed_at,
            "source_url": url,
            "profile_url": f"https://github.com/{clean_username}",
            "limitations": self.metadata.limitations,
        }

        # Early syntax validation for characters rejected by GitLeak/GitHub
        invalid_chars = set(" !@#$%^&*()+=[]{}|\\;:'\",<>/?`~")
        if any(c in clean_username for c in invalid_chars):
            ev_hash = compute_evidence_hash(url, 400, "invalid_username_characters")
            return [
                {
                    **base,
                    "status": FindingStatus.error.value,
                    "source_status": SourceStatus.error.value,
                    "verification_status": VerificationStatus.unverified.value,
                    "finding_type": "error",
                    "title": f"GitLeak rejected username '{clean_username}'",
                    "evidence": "Username contains invalid characters. Only alphanumeric characters, hyphens, and dots are allowed.",
                    "confidence": Confidence.none.value,
                    "data": {"error": "invalid_username_characters", "username": clean_username},
                    "evidence_hash": ev_hash,
                }
            ]

        try:
            await validate_safe_url_async(url)
            headers = {
                "User-Agent": settings.user_agent,
                "Accept": "application/json",
            }
            async with create_safe_client(
                timeout=httpx.Timeout(self.metadata.timeout, connect=5.0),
                headers=headers,
            ) as client:
                resp = await client.get(url)

            status_code = resp.status_code

            # Handle 404: Nonexistent GitHub account
            if status_code == 404:
                ev_hash = compute_evidence_hash(url, 404, "not_found")
                return [
                    {
                        **base,
                        "status": FindingStatus.not_found.value,
                        "source_status": SourceStatus.no_match.value,
                        "verification_status": VerificationStatus.unverified.value,
                        "finding_type": "not_found",
                        "title": f"GitHub user '{clean_username}' not found on GitLeak",
                        "evidence": "GitLeak API returned HTTP 404: GitHub user not found.",
                        "confidence": Confidence.medium.value,
                        "confidence_reasons": ["GitLeak confirmed user does not exist on GitHub"],
                        "data": {"status_code": 404},
                        "evidence_hash": ev_hash,
                    }
                ]

            # Handle 400: Invalid username format rejected by upstream API
            if status_code == 400:
                err_msg = "Username contains invalid characters."
                try:
                    err_json = resp.json()
                    err_msg = err_json.get("message", err_msg)
                except Exception:
                    pass
                ev_hash = compute_evidence_hash(url, 400, err_msg)
                return [
                    {
                        **base,
                        "status": FindingStatus.error.value,
                        "source_status": SourceStatus.error.value,
                        "verification_status": VerificationStatus.unverified.value,
                        "finding_type": "error",
                        "title": f"GitLeak validation error for '{clean_username}'",
                        "evidence": f"GitLeak API returned HTTP 400: {err_msg}",
                        "confidence": Confidence.none.value,
                        "data": {"status_code": 400, "message": err_msg},
                        "evidence_hash": ev_hash,
                    }
                ]

            # Handle 429: Rate limited
            if status_code == 429:
                ev_hash = compute_evidence_hash(url, 429, "rate_limited")
                return [
                    {
                        **base,
                        "status": FindingStatus.unknown.value,
                        "source_status": SourceStatus.rate_limited.value,
                        "verification_status": VerificationStatus.unverified.value,
                        "finding_type": "rate_limited",
                        "title": f"GitLeak rate limit exceeded for '{clean_username}'",
                        "evidence": "GitLeak API returned HTTP 429 Too Many Requests.",
                        "confidence": Confidence.none.value,
                        "confidence_reasons": ["Rate limited by GitLeak public API"],
                        "data": {"status_code": 429},
                        "evidence_hash": ev_hash,
                    }
                ]

            # Handle 5xx: Provider unavailable or internal server errors
            if status_code >= 500:
                ev_hash = compute_evidence_hash(url, status_code, f"server_error_{status_code}")
                return [
                    {
                        **base,
                        "status": FindingStatus.unknown.value,
                        "source_status": SourceStatus.unavailable.value,
                        "verification_status": VerificationStatus.unverified.value,
                        "finding_type": "service_unavailable",
                        "title": f"GitLeak service unavailable (HTTP {status_code})",
                        "evidence": f"GitLeak API returned HTTP {status_code}. Provider is temporarily unavailable.",
                        "confidence": Confidence.none.value,
                        "confidence_reasons": [f"HTTP {status_code} server error"],
                        "data": {"status_code": status_code},
                        "evidence_hash": ev_hash,
                    }
                ]

            # Parse JSON on HTTP 200
            if status_code == 200:
                try:
                    payload = resp.json()
                except Exception as exc:
                    ev_hash = compute_evidence_hash(url, status_code, "invalid_json")
                    return [
                        {
                            **base,
                            "status": FindingStatus.error.value,
                            "source_status": SourceStatus.error.value,
                            "verification_status": VerificationStatus.unverified.value,
                            "finding_type": "parse_error",
                            "title": f"GitLeak invalid JSON response for '{clean_username}'",
                            "evidence": f"Failed to parse JSON response: {exc}",
                            "confidence": Confidence.none.value,
                            "data": {"error": str(exc)},
                            "evidence_hash": ev_hash,
                        }
                    ]

                if not isinstance(payload, dict):
                    ev_hash = compute_evidence_hash(url, status_code, "unexpected_schema")
                    return [
                        {
                            **base,
                            "status": FindingStatus.error.value,
                            "source_status": SourceStatus.error.value,
                            "verification_status": VerificationStatus.unverified.value,
                            "finding_type": "schema_error",
                            "title": f"GitLeak unexpected response schema for '{clean_username}'",
                            "evidence": "GitLeak API returned non-dictionary JSON payload.",
                            "confidence": Confidence.none.value,
                            "data": {"payload_type": type(payload).__name__},
                            "evidence_hash": ev_hash,
                        }
                    ]

                # Extract validated fields
                raw_emails = payload.get("emails", [])
                metadata = payload.get("metadata", {})
                user_profile = metadata.get("userProfile") or {}

                # 1. Process commit emails
                commit_emails: list[dict[str, Any]] = []
                if isinstance(raw_emails, list):
                    for em in raw_emails:
                        if not isinstance(em, dict):
                            continue
                        e_addr = str(em.get("email", "")).strip().lower()
                        if not e_addr or "@" not in e_addr:
                            continue
                        committer = str(em.get("committer", "")).strip()
                        commit_url = str(em.get("commitUrl", "")).strip()
                        commit_emails.append(
                            {
                                "email": e_addr,
                                "committer": committer or clean_username,
                                "commit_url": commit_url,
                                "classification": "public_commit_email_candidate",
                                "provider": "GitLeak",
                                "verification_status": "candidate",
                                "is_verified_owner": False,
                                "is_noreply": "noreply" in e_addr,
                                "observed_at": observed_at.isoformat(),
                            }
                        )

                # 2. Process filtered emails (e.g. noreply)
                filtered_out_emails: list[dict[str, Any]] = []
                raw_filtered = metadata.get("filteredOutEmails", [])
                if isinstance(raw_filtered, list):
                    for fe in raw_filtered:
                        if isinstance(fe, str) and "@" in fe:
                            clean_fe = fe.strip().lower()
                            filtered_out_emails.append(
                                {
                                    "email": clean_fe,
                                    "classification": "github_noreply_address"
                                    if "noreply" in clean_fe
                                    else "filtered_email",
                                    "provider": "GitLeak",
                                    "verification_status": "unverified",
                                    "is_verified_owner": False,
                                    "is_noreply": True,
                                    "observed_at": observed_at.isoformat(),
                                }
                            )

                # 3. Process activity heatmap & estimated timezone
                activity_heatmap = metadata.get("activityHeatmap", {})
                peak_activity = activity_heatmap.get("peakActivity", {})
                peak_hour = peak_activity.get("hour") if isinstance(peak_activity, dict) else None
                tz_info = estimate_timezone_from_peak_hour(peak_hour)

                # 4. Process public SSH keys (never private keys!)
                clean_ssh_keys: list[dict[str, Any]] = []
                raw_ssh_keys = metadata.get("sshKeys", [])
                if isinstance(raw_ssh_keys, list):
                    for k in raw_ssh_keys:
                        if not isinstance(k, dict):
                            continue
                        raw_key = str(k.get("key", "")).strip()
                        if not raw_key or "PRIVATE KEY" in raw_key:
                            continue
                        key_parts = raw_key.split()
                        key_type = key_parts[0] if len(key_parts) > 0 else "ssh-key"
                        fp = hashlib.sha256(raw_key.encode("utf-8")).hexdigest()[:16]
                        clean_ssh_keys.append(
                            {
                                "id": k.get("id"),
                                "key_type": key_type,
                                "fingerprint_sha256": fp,
                                "key_preview": raw_key[:48] + "..."
                                if len(raw_key) > 48
                                else raw_key,
                                "created_at": k.get("created_at"),
                                "last_used": k.get("last_used"),
                            }
                        )

                # 5. Process public GPG keys (never private keys!)
                clean_gpg_keys: list[dict[str, Any]] = []
                raw_gpg_keys = metadata.get("gpgKeys", [])
                if isinstance(raw_gpg_keys, list):
                    for k in raw_gpg_keys:
                        if not isinstance(k, dict):
                            continue
                        raw_key = str(k.get("key") or k.get("raw") or "").strip()
                        if "PRIVATE KEY" in raw_key:
                            continue
                        clean_gpg_keys.append(
                            {
                                "id": k.get("id") or k.get("key_id"),
                                "key_id": k.get("key_id"),
                                "fingerprint": k.get("fingerprint"),
                                "emails": k.get("emails", []),
                                "created_at": k.get("created_at"),
                                "expires_at": k.get("expires_at"),
                            }
                        )

                total_commits_processed = metadata.get("totalCommitsProcessed", 0)
                emails_found = metadata.get("emailsFound", len(commit_emails))
                filtered_count = metadata.get("filteredEmails", len(filtered_out_emails))
                execution_time_ms = metadata.get("executionTimeMs", 0)
                discovered_usernames = metadata.get("discoveredUsernames", [clean_username])

                # Build consolidated GitLeak GitHub enrichment payload
                enrichment_data: dict[str, Any] = {
                    "username": clean_username,
                    "platform": "GitHub",
                    "display_name": user_profile.get("name") or clean_username,
                    "avatar_url": user_profile.get("avatar_url"),
                    "bio": user_profile.get("bio"),
                    "location": user_profile.get("location"),
                    "website": user_profile.get("blog"),
                    "company": user_profile.get("company"),
                    "public_repos": user_profile.get("public_repos"),
                    "followers": user_profile.get("followers"),
                    "following": user_profile.get("following"),
                    "created_at": user_profile.get("created_at"),
                    "updated_at": user_profile.get("updated_at"),
                    "profile_url": f"https://github.com/{clean_username}",
                    "commit_emails": commit_emails,
                    "filtered_out_emails": filtered_out_emails,
                    "total_commits_processed": total_commits_processed,
                    "emails_found": emails_found,
                    "filtered_emails_count": filtered_count,
                    "execution_time_ms": execution_time_ms,
                    "discovered_usernames": discovered_usernames,
                    "activity_heatmap": activity_heatmap,
                    "estimated_timezone": tz_info,
                    "ssh_keys": clean_ssh_keys,
                    "gpg_keys": clean_gpg_keys,
                }

                ev_summary = (
                    f"GitLeak found {len(commit_emails)} commit email(s) across "
                    f"{total_commits_processed} commit(s) for '{clean_username}'"
                )
                ev_hash = compute_evidence_hash(url, 200, ev_summary)

                findings: list[dict[str, Any]] = [
                    {
                        **base,
                        "status": FindingStatus.found.value,
                        "source_status": SourceStatus.succeeded.value,
                        "verification_status": VerificationStatus.candidate.value,
                        "finding_type": "account_enrichment",
                        "title": f"GitLeak GitHub Intelligence for '{clean_username}'",
                        "evidence": ev_summary + f" in {execution_time_ms}ms.",
                        "confidence": Confidence.high.value,
                        "confidence_reasons": [
                            "Public Git commit history analysis by GitLeak API",
                            "Public cryptographic keys and activity heatmap resolved",
                        ],
                        "display_name": enrichment_data["display_name"],
                        "username": clean_username,
                        "profile_url": f"https://github.com/{clean_username}",
                        "data": enrichment_data,
                        "evidence_hash": ev_hash,
                    }
                ]

                # Emit separate distinct findings for discovered commit email candidates
                for idx, ce in enumerate(commit_emails):
                    c_email = ce["email"]
                    c_committer = ce["committer"]
                    c_url = ce["commit_url"]
                    c_ev_hash = compute_evidence_hash(c_url, 200, f"{c_email}:{c_committer}")
                    findings.append(
                        {
                            "id": f"{fid}-email-{idx}",
                            "investigation_id": inv_id,
                            "module_id": self.metadata.id,
                            "module_version": self.metadata.version,
                            "source_id": self.metadata.id,
                            "source_name": self.metadata.source_name,
                            "target_type": TargetType.email.value,
                            "search_type": TargetType.username.value,
                            "matched_identifier": c_email,
                            "observed_at": observed_at,
                            "source_url": c_url or url,
                            "status": FindingStatus.info.value,
                            "source_status": SourceStatus.succeeded.value,
                            "verification_status": VerificationStatus.candidate.value,
                            "finding_type": "public_commit_email_candidate",
                            "title": f"Public Commit Email Candidate: {c_email}",
                            "evidence": (
                                f"Email '{c_email}' discovered in public Git commit {c_url} "
                                f"authored by '{c_committer}'. Note: A commit author email does not "
                                "prove profile ownership."
                            ),
                            "confidence": Confidence.medium.value,
                            "confidence_reasons": [
                                "Discovered in public Git commit author metadata via GitLeak"
                            ],
                            "data": {
                                "email": c_email,
                                "email_classification": "public_commit_email_candidate",
                                "github_username": clean_username,
                                "committer_name": c_committer,
                                "commit_url": c_url,
                                "provider": "GitLeak",
                                "verification_status": "candidate",
                                "is_verified_owner": False,
                                "is_noreply": ce["is_noreply"],
                            },
                            "evidence_hash": c_ev_hash,
                        }
                    )

                return findings

            # Unexpected HTTP status
            ev_hash = compute_evidence_hash(url, status_code, f"unexpected_{status_code}")
            return [
                {
                    **base,
                    "status": FindingStatus.unknown.value,
                    "source_status": SourceStatus.unavailable.value,
                    "verification_status": VerificationStatus.unverified.value,
                    "finding_type": "unexpected_status",
                    "title": f"GitLeak check returned unexpected status {status_code}",
                    "evidence": f"HTTP {status_code} received from {url}.",
                    "confidence": Confidence.none.value,
                    "data": {"status_code": status_code},
                    "evidence_hash": ev_hash,
                }
            ]

        except httpx.TimeoutException:
            ev_hash = compute_evidence_hash(url, None, "timeout")
            return [
                {
                    **base,
                    "status": FindingStatus.unknown.value,
                    "source_status": SourceStatus.unavailable.value,
                    "verification_status": VerificationStatus.unverified.value,
                    "finding_type": "timeout",
                    "title": f"GitLeak lookup timed out for '{clean_username}'",
                    "evidence": f"GitLeak API connection timed out after {self.metadata.timeout}s.",
                    "confidence": Confidence.none.value,
                    "data": {"error": "timeout"},
                    "evidence_hash": ev_hash,
                }
            ]
        except Exception as exc:
            ev_hash = compute_evidence_hash(url, None, f"error: {str(exc)}")
            return [
                {
                    **base,
                    "status": FindingStatus.error.value,
                    "source_status": SourceStatus.error.value,
                    "verification_status": VerificationStatus.unverified.value,
                    "finding_type": "error",
                    "title": f"GitLeak execution failed for '{clean_username}'",
                    "evidence": f"Internal or network error: {type(exc).__name__}: {str(exc)}",
                    "confidence": Confidence.none.value,
                    "data": {"error": str(exc)},
                    "evidence_hash": ev_hash,
                }
            ]
