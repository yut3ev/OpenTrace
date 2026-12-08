"""Gravatar public profile discovery module."""

from __future__ import annotations

import hashlib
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
from opentrace.modules.base import ModuleMetadata, OSINTModule


class GravatarEmailModule(OSINTModule):
    """Discovers public Gravatar profiles associated with an email hash."""

    _metadata = ModuleMetadata(
        id="email.gravatar",
        name="Gravatar Profile Discovery",
        version="0.1.0",
        supported_targets=[TargetType.email],
        source_name="Gravatar",
        source_url="https://en.gravatar.com/{hash}.json",
        description="Queries public Gravatar profile entries matching the MD5 email hash.",
        category="email",
        access_type="public_api",
        enabled=True,
        implementation_status="implemented",
        limitations=["Only retrieves profiles explicitly marked public by the owner."],
        timeout=5.0,
        max_requests=1,
    )

    @property
    def metadata(self) -> ModuleMetadata:
        return self._metadata

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        settings = get_settings()
        inv_id = (context or {}).get("investigation_id", "")
        observed_at = datetime.now(UTC)

        clean_email = target.strip().lower()
        email_hash = hashlib.sha256(clean_email.encode("utf-8")).hexdigest()
        url = f"https://en.gravatar.com/{email_hash}.json"
        headers = {"User-Agent": settings.user_agent, "Accept": "application/json"}
        fid = str(uuid.uuid4())
        base = {
            "id": fid,
            "investigation_id": inv_id,
            "module_id": self.metadata.id,
            "source_id": self.metadata.id,
            "source_name": self.metadata.source_name,
            "target_type": TargetType.email.value,
            "search_type": TargetType.email.value,
            "matched_identifier": target,
            "observed_at": observed_at,
            "source_url": url,
            "limitations": self.metadata.limitations,
        }

        try:
            from opentrace.core.ssrf import create_safe_client, validate_safe_url_async

            await validate_safe_url_async(url)
            async with create_safe_client(
                timeout=httpx.Timeout(self.metadata.timeout, connect=5.0),
                headers=headers,
            ) as client:
                res = await client.get(url)

            if res.status_code == 200:
                body = res.json()
                entries = body.get("entry", [])
                if entries:
                    entry = entries[0]
                    display_name = entry.get("displayName") or entry.get("preferredUsername")
                    profile_url = entry.get("profileUrl")
                    about_me = entry.get("aboutMe")
                    photos = entry.get("photos", [])
                    avatar_url = entry.get("thumbnailUrl") or (
                        photos[0].get("value") if photos else None
                    )
                    current_location = entry.get("currentLocation")
                    verified_accounts = entry.get("accounts", [])
                    public_urls = [
                        u.get("value")
                        for u in (entry.get("urls") or [])
                        if isinstance(u, dict) and u.get("value")
                    ]
                    public_emails = [
                        {
                            "value": e.get("value"),
                            "visibility": "public",
                            "is_inferred": False,
                        }
                        for e in (entry.get("emails") or [])
                        if isinstance(e, dict) and e.get("value")
                    ]

                    return [
                        {
                            **base,
                            "status": FindingStatus.found.value,
                            "source_status": SourceStatus.succeeded.value,
                            "verification_status": VerificationStatus.verified.value,
                            "display_name": display_name,
                            "username": entry.get("preferredUsername"),
                            "profile_url": profile_url,
                            "title": f"Gravatar public profile found for '{target}'",
                            "evidence": f"Confirmed public Gravatar profile associated with email hash. Display name: '{display_name}'. Profile: {profile_url}.",
                            "confidence": Confidence.high.value,
                            "confidence_reasons": [
                                "HTTP 200 and verified public Gravatar entry returned"
                            ],
                            "data": {
                                "originating_engine": "hashtray",
                                "visibility": "public",
                                "is_inferred": False,
                                "hash": email_hash,
                                "gravatar_hash_sha256": email_hash,
                                "displayName": display_name,
                                "display_name": display_name,
                                "preferred_username": entry.get("preferredUsername"),
                                "profileUrl": profile_url,
                                "profile_url": profile_url,
                                "aboutMe": about_me,
                                "bio": about_me,
                                "avatar_url": avatar_url,
                                "location": current_location,
                                "verified_accounts": verified_accounts,
                                "public_urls": public_urls,
                                "public_emails": public_emails,
                            },
                            "evidence_hash": compute_evidence_hash(
                                url, 200, f"gravatar:{email_hash}"
                            ),
                        }
                    ]
                else:
                    return [
                        {
                            **base,
                            "status": FindingStatus.not_found.value,
                            "source_status": SourceStatus.no_match.value,
                            "verification_status": VerificationStatus.unverified.value,
                            "title": f"No Gravatar profile for '{target}'",
                            "evidence": "Gravatar returned empty entry list.",
                            "confidence": Confidence.medium.value,
                            "data": {"status_code": 200, "entries": 0},
                            "evidence_hash": compute_evidence_hash(url, 200, "empty"),
                        }
                    ]
            elif res.status_code == 404:
                return [
                    {
                        **base,
                        "status": FindingStatus.not_found.value,
                        "source_status": SourceStatus.no_match.value,
                        "verification_status": VerificationStatus.unverified.value,
                        "title": f"No Gravatar profile for '{target}'",
                        "evidence": f"Gravatar API returned 404 (no public profile exists for hash {email_hash}).",
                        "confidence": Confidence.medium.value,
                        "confidence_reasons": ["HTTP 404 from Gravatar API"],
                        "data": {"status_code": 404, "hash": email_hash},
                        "evidence_hash": compute_evidence_hash(url, 404, "not_found"),
                    }
                ]
            else:
                return [
                    {
                        **base,
                        "status": FindingStatus.unknown.value,
                        "source_status": SourceStatus.error.value,
                        "title": f"Gravatar check returned status {res.status_code}",
                        "evidence": f"HTTP {res.status_code} received from {url}.",
                        "confidence": Confidence.none.value,
                        "data": {"status_code": res.status_code},
                        "evidence_hash": compute_evidence_hash(url, res.status_code, "unknown"),
                    }
                ]
        except Exception as exc:
            return [
                {
                    **base,
                    "status": FindingStatus.unknown.value,
                    "source_status": SourceStatus.error.value,
                    "title": f"Gravatar check failed for '{target}'",
                    "evidence": f"Network error: {type(exc).__name__}: {str(exc)}",
                    "confidence": Confidence.none.value,
                    "data": {"error": str(exc)},
                    "evidence_hash": compute_evidence_hash(url, None, f"error:{exc}"),
                }
            ]


class HashtrayGravatarUsernameModule(OSINTModule):
    """Hashtray-inspired Gravatar username-to-profile and hash correlation module."""

    _metadata = ModuleMetadata(
        id="username.hashtray_gravatar",
        name="Hashtray Gravatar Intelligence",
        version="1.0.0",
        supported_targets=[TargetType.username],
        source_name="Gravatar (Hashtray)",
        source_url="https://en.gravatar.com",
        description="Extracts public Gravatar profile metadata, linked accounts, and labeled email candidates from username.",
        category="social",
        access_type="public_api",
        license="GPL-3.0-compatible clean-room",
        limitations=[
            "Inferred email candidates are strictly labeled candidate/inferred and are NOT verified addresses.",
        ],
        timeout=6.0,
        max_requests=1,
    )

    @property
    def metadata(self) -> ModuleMetadata:
        return self._metadata

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        import urllib.parse

        settings = get_settings()
        inv_id = (context or {}).get("investigation_id", "")
        observed_at = datetime.now(UTC)
        clean_user = target.strip().lower()
        encoded_user = urllib.parse.quote(clean_user)
        url = f"https://en.gravatar.com/{encoded_user}.json"
        fid = str(uuid.uuid4())
        base: dict[str, Any] = {
            "id": fid,
            "investigation_id": inv_id,
            "module_id": self.metadata.id,
            "source_id": self.metadata.id,
            "source_name": self.metadata.source_name,
            "target_type": TargetType.username.value,
            "search_type": TargetType.username.value,
            "matched_identifier": clean_user,
            "observed_at": observed_at,
            "source_url": f"https://gravatar.com/{encoded_user}",
            "limitations": self.metadata.limitations,
        }

        try:
            from opentrace.core.ssrf import create_safe_client, validate_safe_url_async

            await validate_safe_url_async(url)
            async with create_safe_client(
                timeout=httpx.Timeout(self.metadata.timeout, connect=4.0),
                headers={"User-Agent": settings.user_agent, "Accept": "application/json"},
            ) as client:
                res = await client.get(url)

            if res.status_code == 200:
                entries = res.json().get("entry", [])
                if entries and isinstance(entries[0], dict):
                    entry = entries[0]
                    display_name = entry.get("displayName") or entry.get("preferredUsername")
                    profile_url = entry.get("profileUrl") or f"https://gravatar.com/{encoded_user}"
                    public_urls = [
                        u.get("value")
                        for u in (entry.get("urls") or [])
                        if isinstance(u, dict) and u.get("value")
                    ]
                    inferred_candidates: list[dict[str, Any]] = []
                    for u in public_urls[:3]:
                        host = str(urllib.parse.urlsplit(str(u)).hostname or "").lower()
                        if host and "." in host and not host.startswith("gravatar."):
                            inferred_candidates.append(
                                {
                                    "candidate_email": f"{clean_user}@{host}",
                                    "is_inferred": True,
                                    "verification_status": "candidate",
                                    "visibility": "public",
                                }
                            )

                    return [
                        {
                            **base,
                            "status": FindingStatus.found.value,
                            "source_status": SourceStatus.succeeded.value,
                            "verification_status": VerificationStatus.verified.value,
                            "display_name": display_name,
                            "username": entry.get("preferredUsername") or clean_user,
                            "profile_url": profile_url,
                            "title": f"Hashtray Gravatar profile found for '{clean_user}'",
                            "evidence": f"Confirmed public Gravatar profile at {profile_url}.",
                            "confidence": Confidence.high.value,
                            "data": {
                                "originating_engine": "hashtray",
                                "visibility": "public",
                                "is_inferred": False,
                                "gravatar_hash": entry.get("hash"),
                                "display_name": display_name,
                                "bio": entry.get("aboutMe"),
                                "avatar_url": entry.get("thumbnailUrl"),
                                "location": entry.get("currentLocation"),
                                "verified_accounts": entry.get("accounts", []),
                                "public_urls": public_urls,
                                "inferred_email_candidates": inferred_candidates,
                            },
                            "evidence_hash": compute_evidence_hash(url, 200, clean_user),
                        }
                    ]
            if res.status_code == 404:
                return [
                    {
                        **base,
                        "status": FindingStatus.not_found.value,
                        "source_status": SourceStatus.no_match.value,
                        "verification_status": VerificationStatus.unverified.value,
                        "title": f"No Gravatar profile for '{clean_user}'",
                        "evidence": "Gravatar returned HTTP 404.",
                        "confidence": Confidence.high.value,
                        "data": {"originating_engine": "hashtray", "status_code": 404},
                        "evidence_hash": compute_evidence_hash(url, 404, None),
                    }
                ]
            return [
                {
                    **base,
                    "status": FindingStatus.unknown.value,
                    "source_status": SourceStatus.unavailable.value,
                    "verification_status": VerificationStatus.unverified.value,
                    "title": f"Hashtray Gravatar returned HTTP {res.status_code}",
                    "evidence": f"HTTP {res.status_code} from Gravatar.",
                    "confidence": Confidence.none.value,
                    "data": {"status_code": res.status_code},
                    "evidence_hash": compute_evidence_hash(url, res.status_code, None),
                }
            ]
        except Exception as exc:
            return [
                {
                    **base,
                    "status": FindingStatus.unknown.value,
                    "source_status": SourceStatus.unavailable.value,
                    "verification_status": VerificationStatus.unverified.value,
                    "title": "Hashtray Gravatar lookup unavailable",
                    "evidence": f"{type(exc).__name__}: {exc}",
                    "confidence": Confidence.none.value,
                    "data": {"error": str(exc)},
                    "evidence_hash": compute_evidence_hash(url, None, "error"),
                }
            ]
