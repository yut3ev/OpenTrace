"""Live Social Media OSINT adapters: MemoryLOL (Twitter/X handle history) & Bluesky Public API."""

from __future__ import annotations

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
from opentrace.core.ssrf import create_safe_client, validate_safe_url
from opentrace.modules.base import ModuleMetadata, OSINTModule

logger = logging.getLogger("opentrace.modules.usernames.social_osint")


class MemoryLOLUsernameModule(OSINTModule):
    """Queries MemoryLOL (api.memory.lol) for historical Twitter/X screen name changes."""

    _metadata = ModuleMetadata(
        id="username.memorylol",
        name="MemoryLOL (Twitter History)",
        version="1.0.0",
        supported_targets=[TargetType.username],
        source_name="MemoryLOL",
        source_url="https://api.memory.lol/v1/tw/{username}",
        description="Historical Twitter/X screen name & account ID lookup across 542M+ indexed accounts.",
        category="Social Media",
        access_type="public_api",
        is_free=True,
        requires_api_key=False,
        timeout=8.0,
        limitations=[
            "Covers historically indexed Twitter/X accounts; recent handle changes may not appear.",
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
        clean = target.strip().lstrip("@")
        url = f"https://api.memory.lol/v1/tw/{clean}"

        base: dict[str, Any] = {
            "id": fid,
            "investigation_id": inv_id,
            "module_id": self.metadata.id,
            "target_type": TargetType.username,
            "target_value": target,
            "source_name": self.metadata.source_name,
            "source_url": f"https://twitter.com/{clean}",
            "category": self.metadata.category,
            "observed_at": observed_at,
        }

        try:
            validate_safe_url(url)
            async with create_safe_client(
                timeout=httpx.Timeout(self.metadata.timeout, connect=4.0),
                headers={"User-Agent": settings.user_agent},
            ) as client:
                res = await client.get(url)

            if res.status_code == 404:
                return [
                    {
                        **base,
                        "status": FindingStatus.not_found,
                        "source_status": SourceStatus.succeeded,
                        "confidence": Confidence.high,
                        "verification_status": VerificationStatus.unverified,
                        "summary": f"No historical Twitter/X handle record found on MemoryLOL for @{clean}.",
                    }
                ]

            if res.status_code == 429:
                return [
                    {
                        **base,
                        "status": FindingStatus.unknown,
                        "source_status": SourceStatus.rate_limited,
                        "confidence": Confidence.low,
                        "verification_status": VerificationStatus.unverified,
                        "summary": "MemoryLOL API rate limit reached.",
                    }
                ]

            if res.status_code != 200:
                return [
                    {
                        **base,
                        "status": FindingStatus.unknown,
                        "source_status": SourceStatus.unavailable,
                        "confidence": Confidence.low,
                        "verification_status": VerificationStatus.unverified,
                        "summary": f"MemoryLOL returned HTTP {res.status_code}.",
                    }
                ]

            payload = res.json()
            accounts = payload.get("accounts") if isinstance(payload, dict) else None
            if not accounts:
                return [
                    {
                        **base,
                        "status": FindingStatus.not_found,
                        "source_status": SourceStatus.succeeded,
                        "confidence": Confidence.high,
                        "verification_status": VerificationStatus.unverified,
                        "summary": f"No historical Twitter/X handle record found on MemoryLOL for @{clean}.",
                    }
                ]

            first = accounts[0]
            account_id = first.get("id_str") or str(first.get("id") or "")
            screen_names = first.get("screen_names") or {}
            handles = list(screen_names.keys())
            history_parts = [
                f"@{h} ({dates[0]}..{dates[-1]})" if isinstance(dates, list) and dates else f"@{h}"
                for h, dates in screen_names.items()
            ]
            all_dates = [
                d
                for dates in screen_names.values()
                if isinstance(dates, list)
                for d in dates
                if isinstance(d, str) and d
            ]
            first_seen = min(all_dates) if all_dates else None
            last_seen = max(all_dates) if all_dates else None
            summary = f"Twitter/X ID {account_id}: " + ", ".join(history_parts[:6])
            return [
                {
                    **base,
                    "status": FindingStatus.found,
                    "source_status": SourceStatus.succeeded,
                    "confidence": Confidence.high,
                    "verification_status": VerificationStatus.verified,
                    "summary": summary,
                    "evidence_reference": compute_evidence_hash(url, 200, summary[:200]),
                    "data": {
                        "username": clean,
                        "account_id": account_id,
                        "created_at": first_seen,
                        "last_seen": last_seen,
                        "historical_handles": handles,
                    },
                    "raw_evidence": {
                        "twitter_id": account_id,
                        "historical_handles": handles,
                        "screen_names": screen_names,
                        "account_count": len(accounts),
                        "api_url": url,
                    },
                }
            ]
        except Exception as exc:
            logger.debug("MemoryLOL error for %s: %s", clean, exc)
            return [
                {
                    **base,
                    "status": FindingStatus.unknown,
                    "source_status": SourceStatus.unavailable,
                    "confidence": Confidence.low,
                    "verification_status": VerificationStatus.unverified,
                    "summary": f"MemoryLOL lookup failed: {type(exc).__name__}",
                }
            ]


class BlueskyUsernameModule(OSINTModule):
    """Queries Bluesky Public AppView API for profile metadata, DID, bio, avatar, and counts."""

    _metadata = ModuleMetadata(
        id="username.bluesky",
        name="Bluesky (AT Protocol)",
        version="1.0.0",
        supported_targets=[TargetType.username],
        source_name="Bluesky",
        source_url="https://bsky.app/profile/{username}.bsky.social",
        description="Public Bluesky / AT Protocol profile lookup (DID, display name, bio, avatar, followers, createdAt).",
        category="Social Media",
        access_type="public_api",
        is_free=True,
        requires_api_key=False,
        timeout=8.0,
        limitations=[
            "Queries default .bsky.social handle unless a custom domain handle is supplied.",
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
        clean = target.strip().lstrip("@")
        actor = clean if "." in clean else f"{clean}.bsky.social"
        api_url = f"https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile?actor={actor}"
        profile_url = f"https://bsky.app/profile/{actor}"

        base: dict[str, Any] = {
            "id": fid,
            "investigation_id": inv_id,
            "module_id": self.metadata.id,
            "target_type": TargetType.username,
            "target_value": target,
            "source_name": self.metadata.source_name,
            "source_url": profile_url,
            "category": self.metadata.category,
            "observed_at": observed_at,
        }

        try:
            validate_safe_url(api_url)
            async with create_safe_client(
                timeout=httpx.Timeout(self.metadata.timeout, connect=4.0),
                headers={"User-Agent": settings.user_agent},
            ) as client:
                res = await client.get(api_url)

            if res.status_code in (400, 404):
                return [
                    {
                        **base,
                        "status": FindingStatus.not_found,
                        "source_status": SourceStatus.succeeded,
                        "confidence": Confidence.high,
                        "verification_status": VerificationStatus.unverified,
                        "summary": f"No Bluesky profile found for {actor}.",
                    }
                ]

            if res.status_code != 200:
                return [
                    {
                        **base,
                        "status": FindingStatus.unknown,
                        "source_status": SourceStatus.unavailable,
                        "confidence": Confidence.low,
                        "verification_status": VerificationStatus.unverified,
                        "summary": f"Bluesky public API returned HTTP {res.status_code}.",
                    }
                ]

            data = res.json()
            handle = data.get("handle") or actor
            display_name = data.get("displayName") or handle
            bio = data.get("description") or ""
            avatar = data.get("avatar") or ""
            followers = data.get("followersCount")
            posts_count = data.get("postsCount")
            created_at = data.get("createdAt")
            summary = f"{display_name} (@{handle})"
            if followers is not None:
                summary += f" · {followers:,} followers"

            return [
                {
                    **base,
                    "status": FindingStatus.found,
                    "source_status": SourceStatus.succeeded,
                    "confidence": Confidence.high,
                    "verification_status": VerificationStatus.verified,
                    "summary": summary,
                    "evidence_reference": compute_evidence_hash(
                        api_url, 200, data.get("did", handle)
                    ),
                    "raw_evidence": {
                        "did": data.get("did"),
                        "handle": handle,
                        "display_name": display_name,
                        "bio": bio,
                        "avatar_url": avatar,
                        "followers_count": followers,
                        "follows_count": data.get("followsCount"),
                        "posts_count": posts_count,
                        "created_at": created_at,
                    },
                }
            ]
        except Exception as exc:
            logger.debug("Bluesky error for %s: %s", actor, exc)
            return [
                {
                    **base,
                    "status": FindingStatus.unknown,
                    "source_status": SourceStatus.unavailable,
                    "confidence": Confidence.low,
                    "verification_status": VerificationStatus.unverified,
                    "summary": f"Bluesky lookup failed: {type(exc).__name__}",
                }
            ]


class ProtonMailUsernameModule(OSINTModule):
    """Queries ProtonMail public HKP keyserver (api.protonmail.ch) for <username>@protonmail.com."""

    _metadata = ModuleMetadata(
        id="username.protonmail_pgp",
        name="ProtonMail PGP (Username)",
        version="1.0.0",
        supported_targets=[TargetType.username],
        source_name="ProtonMail PKS",
        source_url="https://api.protonmail.ch/pks/lookup?op=index&search={username}@protonmail.com",
        description="Checks if <username>@protonmail.com has a published PGP key and extracts fingerprint & creation date.",
        category="Email & Identity",
        access_type="public_api",
        is_free=True,
        requires_api_key=False,
        timeout=8.0,
        limitations=[
            "Checks @protonmail.com address only; custom domains require email target search.",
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
        clean = target.strip().lstrip("@")
        email_addr = clean if "@" in clean else f"{clean}@protonmail.com"
        url = f"https://api.protonmail.ch/pks/lookup?op=index&search={email_addr}"

        base: dict[str, Any] = {
            "id": fid,
            "investigation_id": inv_id,
            "module_id": self.metadata.id,
            "target_type": TargetType.username,
            "target_value": target,
            "source_name": self.metadata.source_name,
            "source_url": url,
            "category": self.metadata.category,
            "observed_at": observed_at,
        }

        try:
            validate_safe_url(url)
            async with create_safe_client(
                timeout=httpx.Timeout(self.metadata.timeout, connect=4.0),
                headers={"User-Agent": settings.user_agent},
            ) as client:
                res = await client.get(url)

            if res.status_code == 404 or "pub:" not in res.text:
                return [
                    {
                        **base,
                        "status": FindingStatus.not_found,
                        "source_status": SourceStatus.succeeded,
                        "confidence": Confidence.high,
                        "verification_status": VerificationStatus.unverified,
                        "summary": f"No public ProtonMail PGP key found for {email_addr}.",
                    }
                ]

            if res.status_code != 200:
                return [
                    {
                        **base,
                        "status": FindingStatus.unknown,
                        "source_status": SourceStatus.unavailable,
                        "confidence": Confidence.low,
                        "verification_status": VerificationStatus.unverified,
                        "summary": f"ProtonMail PKS returned HTTP {res.status_code}.",
                    }
                ]

            fingerprint = None
            bits = None
            created_iso = None
            for line in res.text.splitlines():
                if line.startswith("pub:"):
                    parts = line.split(":")
                    if len(parts) >= 5:
                        fingerprint = parts[1]
                        bits = parts[3]
                        if parts[4].isdigit():
                            created_iso = datetime.fromtimestamp(int(parts[4]), tz=UTC).strftime(
                                "%Y-%m-%d"
                            )
                    break

            summary = f"{email_addr} PGP key found"
            if fingerprint:
                summary += f" (FP: {fingerprint[:16]}...)"
            if created_iso:
                summary += f" · created {created_iso}"

            return [
                {
                    **base,
                    "status": FindingStatus.found,
                    "source_status": SourceStatus.succeeded,
                    "confidence": Confidence.high,
                    "verification_status": VerificationStatus.verified,
                    "summary": summary,
                    "evidence_reference": compute_evidence_hash(
                        url, 200, fingerprint or email_addr
                    ),
                    "data": {
                        "username": clean,
                        "email": email_addr,
                        "created_at": created_iso,
                        "fingerprint": fingerprint,
                    },
                    "raw_evidence": {
                        "proton_email": email_addr,
                        "fingerprint": fingerprint,
                        "key_bits": bits,
                        "created_at": created_iso,
                    },
                }
            ]
        except Exception as exc:
            logger.debug("ProtonMail PKS error for %s: %s", email_addr, exc)
            return [
                {
                    **base,
                    "status": FindingStatus.unknown,
                    "source_status": SourceStatus.unavailable,
                    "confidence": Confidence.low,
                    "verification_status": VerificationStatus.unverified,
                    "summary": f"ProtonMail PKS lookup failed: {type(exc).__name__}",
                }
            ]
