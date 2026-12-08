"""Social, microblogging & bio link username adapters: Mastodon, Bluesky, Reddit, Telegram, Keybase, Linktree, Medium, Substack."""

from __future__ import annotations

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


class MastodonUsernameModule(OSINTModule):
    """Checks public Mastodon accounts on the flagship mastodon.social instance."""

    _metadata = ModuleMetadata(
        id="username.mastodon",
        name="Mastodon (social)",
        version="0.1.0",
        supported_targets=[TargetType.username],
        source_name="Mastodon",
        source_url="https://mastodon.social/@{username}",
        description="Queries public Mastodon accounts via the official ActivityPub lookup API.",
        category="social",
        access_type="public_api",
        enabled=True,
        implementation_status="implemented",
        limitations=["Checks the primary mastodon.social server instance."],
    )

    @property
    def metadata(self) -> ModuleMetadata:
        return self._metadata

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        settings = get_settings()
        inv_id = (context or {}).get("investigation_id", "")
        observed_at = datetime.now(UTC)
        url = f"https://mastodon.social/api/v1/accounts/lookup?acct={target}"
        headers = {"User-Agent": settings.user_agent, "Accept": "application/json"}
        fid = str(uuid.uuid4())
        base = {
            "id": fid,
            "investigation_id": inv_id,
            "module_id": self.metadata.id,
            "source_id": self.metadata.id,
            "source_name": self.metadata.source_name,
            "target_type": TargetType.username.value,
            "search_type": TargetType.username.value,
            "matched_identifier": target,
            "username": target,
            "observed_at": observed_at,
            "source_url": f"https://mastodon.social/@{target}",
            "profile_url": f"https://mastodon.social/@{target}",
            "limitations": self.metadata.limitations,
        }

        try:
            async with httpx.AsyncClient(
                timeout=httpx.Timeout(self.metadata.timeout, connect=5.0)
            ) as client:
                res = await client.get(url, headers=headers)

            if res.status_code == 200:
                import html as _html
                import re as _re

                data = res.json()
                display_name = data.get("display_name") or target
                profile_url = data.get("url") or f"https://mastodon.social/@{target}"
                raw_note = str(data.get("note") or "")
                bio_text = _re.sub(r"<[^>]+>", " ", _html.unescape(raw_note))
                clean_bio: str | None = _re.sub(r"\s+", " ", bio_text).strip() or None
                avatar_url = data.get("avatar") or data.get("avatar_static")
                linked_socials: list[dict[str, str]] = []
                for fld in data.get("fields") or []:
                    if isinstance(fld, dict):
                        val_html = str(fld.get("value") or "")
                        m_href = _re.search(r'href="(https?://[^"]+)"', val_html)
                        if m_href:
                            linked_socials.append(
                                {
                                    "platform": str(fld.get("name") or "Website"),
                                    "url": m_href.group(1),
                                }
                            )
                return [
                    {
                        **base,
                        "status": FindingStatus.found.value,
                        "source_status": SourceStatus.succeeded.value,
                        "verification_status": VerificationStatus.verified.value,
                        "display_name": display_name,
                        "profile_url": profile_url,
                        "title": f"Mastodon user '{target}' found",
                        "evidence": f"Confirmed public Mastodon account at {profile_url}. Display name: {display_name}.",
                        "confidence": Confidence.high.value,
                        "confidence_reasons": [
                            "HTTP 200 from Mastodon account lookup API",
                            "Valid account ID and profile URL returned",
                        ],
                        "data": {
                            "id": data.get("id"),
                            "acct": data.get("acct"),
                            "display_name": display_name,
                            "avatar_url": avatar_url,
                            "bio": clean_bio,
                            "followers": data.get("followers_count"),
                            "followers_count": data.get("followers_count"),
                            "following": data.get("following_count"),
                            "posts": data.get("statuses_count"),
                            "created_at": str(data.get("created_at") or "")[:10] or None,
                            "bot": data.get("bot"),
                            "linked_socials": linked_socials or None,
                        },
                        "evidence_hash": compute_evidence_hash(url, 200, f"mastodon:{target}"),
                    }
                ]
            elif res.status_code == 404:
                return [
                    {
                        **base,
                        "status": FindingStatus.not_found.value,
                        "source_status": SourceStatus.no_match.value,
                        "verification_status": VerificationStatus.unverified.value,
                        "title": f"Mastodon user '{target}' not found",
                        "evidence": f"Mastodon lookup returned 404 Not Found at {url}.",
                        "confidence": Confidence.medium.value,
                        "confidence_reasons": ["HTTP 404 from Mastodon API"],
                        "data": {"status_code": 404},
                        "evidence_hash": compute_evidence_hash(url, 404, "not_found"),
                    }
                ]
            else:
                return [
                    {
                        **base,
                        "status": FindingStatus.unknown.value,
                        "source_status": SourceStatus.error.value,
                        "title": f"Mastodon check returned status {res.status_code}",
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
                    "title": f"Mastodon check failed for '{target}'",
                    "evidence": f"Network error: {type(exc).__name__}: {str(exc)}",
                    "confidence": Confidence.none.value,
                    "data": {"error": str(exc)},
                    "evidence_hash": compute_evidence_hash(url, None, f"error:{exc}"),
                }
            ]


class BlueskyUsernameModule(OSINTModule):
    """Checks public Bluesky handles on the AT Protocol public directory."""

    _metadata = ModuleMetadata(
        id="username.bluesky",
        name="Bluesky",
        version="0.1.0",
        supported_targets=[TargetType.username],
        source_name="Bluesky",
        source_url="https://bsky.app/profile/{username}.bsky.social",
        description="Queries public AT Protocol profile information on Bluesky.",
        category="social",
        access_type="public_api",
        enabled=True,
        implementation_status="implemented",
        limitations=["Checks the primary .bsky.social handle suffix."],
    )

    @property
    def metadata(self) -> ModuleMetadata:
        return self._metadata

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        settings = get_settings()
        inv_id = (context or {}).get("investigation_id", "")
        observed_at = datetime.now(UTC)
        handle = f"{target}.bsky.social"
        url = f"https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile?actor={handle}"
        headers = {"User-Agent": settings.user_agent, "Accept": "application/json"}
        fid = str(uuid.uuid4())
        base = {
            "id": fid,
            "investigation_id": inv_id,
            "module_id": self.metadata.id,
            "source_id": self.metadata.id,
            "source_name": self.metadata.source_name,
            "target_type": TargetType.username.value,
            "search_type": TargetType.username.value,
            "matched_identifier": target,
            "username": target,
            "observed_at": observed_at,
            "source_url": f"https://bsky.app/profile/{handle}",
            "profile_url": f"https://bsky.app/profile/{handle}",
            "limitations": self.metadata.limitations,
        }

        try:
            async with httpx.AsyncClient(
                timeout=httpx.Timeout(self.metadata.timeout, connect=5.0)
            ) as client:
                res = await client.get(url, headers=headers)

            if res.status_code == 200:
                data = res.json()
                display_name = data.get("displayName") or target
                return [
                    {
                        **base,
                        "status": FindingStatus.found.value,
                        "source_status": SourceStatus.succeeded.value,
                        "verification_status": VerificationStatus.verified.value,
                        "display_name": display_name,
                        "title": f"Bluesky user '{target}' found",
                        "evidence": f"Confirmed public Bluesky account for @{handle}. Display name: {display_name}.",
                        "confidence": Confidence.high.value,
                        "confidence_reasons": [
                            "HTTP 200 and DID record returned from Bluesky public API"
                        ],
                        "data": {
                            "did": data.get("did"),
                            "handle": data.get("handle"),
                            "display_name": display_name,
                            "displayName": display_name,
                            "avatar_url": data.get("avatar"),
                            "bio": data.get("description"),
                            "followers": data.get("followersCount"),
                            "following": data.get("followsCount"),
                            "posts": data.get("postsCount"),
                            "created_at": str(data.get("createdAt") or "")[:10] or None,
                        },
                        "evidence_hash": compute_evidence_hash(url, 200, f"bluesky:{target}"),
                    }
                ]
            elif res.status_code in (400, 404):
                return [
                    {
                        **base,
                        "status": FindingStatus.not_found.value,
                        "source_status": SourceStatus.no_match.value,
                        "verification_status": VerificationStatus.unverified.value,
                        "title": f"Bluesky user '{target}' not found",
                        "evidence": f"Bluesky API confirmed handle @{handle} does not exist.",
                        "confidence": Confidence.medium.value,
                        "confidence_reasons": ["AT Protocol resolver indicated actor not found"],
                        "data": {"status_code": res.status_code},
                        "evidence_hash": compute_evidence_hash(url, res.status_code, "not_found"),
                    }
                ]
            else:
                return [
                    {
                        **base,
                        "status": FindingStatus.unknown.value,
                        "source_status": SourceStatus.error.value,
                        "title": f"Bluesky returned status {res.status_code}",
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
                    "title": f"Bluesky check failed for '{target}'",
                    "evidence": f"Network error: {type(exc).__name__}: {str(exc)}",
                    "confidence": Confidence.none.value,
                    "data": {"error": str(exc)},
                    "evidence_hash": compute_evidence_hash(url, None, f"error:{exc}"),
                }
            ]


class RedditUsernameModule(OSINTModule):
    """Checks public Reddit user profile existence via about.json."""

    _metadata = ModuleMetadata(
        id="username.reddit",
        name="Reddit",
        version="0.1.0",
        supported_targets=[TargetType.username],
        source_name="Reddit",
        source_url="https://www.reddit.com/user/{username}",
        description="Queries public Reddit user karma, account creation date, and status.",
        category="social",
        access_type="public_api",
        enabled=True,
        implementation_status="implemented",
        limitations=["Strict User-Agent check and rate limiting apply."],
    )

    @property
    def metadata(self) -> ModuleMetadata:
        return self._metadata

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        settings = get_settings()
        inv_id = (context or {}).get("investigation_id", "")
        observed_at = datetime.now(UTC)
        url = f"https://www.reddit.com/user/{target}/about.json"
        headers = {
            "User-Agent": f"{settings.user_agent} (OSINT verification)",
            "Accept": "application/json",
        }
        fid = str(uuid.uuid4())
        base = {
            "id": fid,
            "investigation_id": inv_id,
            "module_id": self.metadata.id,
            "source_id": self.metadata.id,
            "source_name": self.metadata.source_name,
            "target_type": TargetType.username.value,
            "search_type": TargetType.username.value,
            "matched_identifier": target,
            "username": target,
            "observed_at": observed_at,
            "source_url": f"https://www.reddit.com/user/{target}",
            "profile_url": f"https://www.reddit.com/user/{target}",
            "limitations": self.metadata.limitations,
        }

        try:
            async with httpx.AsyncClient(
                timeout=httpx.Timeout(self.metadata.timeout, connect=5.0)
            ) as client:
                res = await client.get(url, headers=headers)

            if res.status_code == 200:
                data = res.json().get("data", {})
                if data.get("name") and not data.get("is_suspended"):
                    return [
                        {
                            **base,
                            "status": FindingStatus.found.value,
                            "source_status": SourceStatus.succeeded.value,
                            "verification_status": VerificationStatus.verified.value,
                            "display_name": data.get("name"),
                            "title": f"Reddit user 'u/{target}' found",
                            "evidence": f"Confirmed active public Reddit user at https://www.reddit.com/user/{target}.",
                            "confidence": Confidence.high.value,
                            "confidence_reasons": [
                                "HTTP 200 and valid Reddit user data schema returned"
                            ],
                            "data": {
                                "name": data.get("name"),
                                "total_karma": data.get("total_karma"),
                                "created_utc": data.get("created_utc"),
                            },
                            "evidence_hash": compute_evidence_hash(url, 200, f"reddit:{target}"),
                        }
                    ]
                else:
                    return [
                        {
                            **base,
                            "status": FindingStatus.not_found.value,
                            "source_status": SourceStatus.no_match.value,
                            "verification_status": VerificationStatus.unverified.value,
                            "title": f"Reddit user 'u/{target}' suspended or missing",
                            "evidence": "Reddit user is suspended or unavailable.",
                            "confidence": Confidence.medium.value,
                            "data": {"status_code": 200, "is_suspended": True},
                            "evidence_hash": compute_evidence_hash(url, 200, "suspended"),
                        }
                    ]
            elif res.status_code == 404:
                return [
                    {
                        **base,
                        "status": FindingStatus.not_found.value,
                        "source_status": SourceStatus.no_match.value,
                        "verification_status": VerificationStatus.unverified.value,
                        "title": f"Reddit user 'u/{target}' not found",
                        "evidence": f"Reddit returned 404 Not Found at {url}.",
                        "confidence": Confidence.medium.value,
                        "confidence_reasons": ["HTTP 404 from Reddit about.json"],
                        "data": {"status_code": 404},
                        "evidence_hash": compute_evidence_hash(url, 404, "not_found"),
                    }
                ]
            elif res.status_code == 403:
                return [
                    {
                        **base,
                        "status": FindingStatus.unknown.value,
                        "source_status": SourceStatus.blocked.value,
                        "title": f"Reddit access restricted for 'u/{target}' (HTTP 403)",
                        "evidence": "Reddit restricted unauthenticated JSON lookup (HTTP 403).",
                        "confidence": Confidence.none.value,
                        "data": {"status_code": 403},
                        "evidence_hash": compute_evidence_hash(url, 403, "blocked"),
                    }
                ]
            elif res.status_code == 429:
                return [
                    {
                        **base,
                        "status": FindingStatus.unknown.value,
                        "source_status": SourceStatus.rate_limited.value,
                        "title": f"Reddit check rate limited for 'u/{target}'",
                        "evidence": "Reddit returned HTTP 429 Too Many Requests.",
                        "confidence": Confidence.none.value,
                        "data": {"status_code": 429},
                        "evidence_hash": compute_evidence_hash(url, 429, "rate_limited"),
                    }
                ]
            else:
                return [
                    {
                        **base,
                        "status": FindingStatus.unknown.value,
                        "source_status": SourceStatus.error.value,
                        "title": f"Reddit returned status {res.status_code}",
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
                    "title": f"Reddit check failed for 'u/{target}'",
                    "evidence": f"Network error: {type(exc).__name__}: {str(exc)}",
                    "confidence": Confidence.none.value,
                    "data": {"error": str(exc)},
                    "evidence_hash": compute_evidence_hash(url, None, f"error:{exc}"),
                }
            ]


class KeybaseUsernameModule(OSINTModule):
    """Checks public cryptographic identity profiles on Keybase."""

    _metadata = ModuleMetadata(
        id="username.keybase",
        name="Keybase",
        version="0.1.0",
        supported_targets=[TargetType.username],
        source_name="Keybase",
        source_url="https://keybase.io/{username}",
        description="Queries public cryptographic proofs, identities, and PGP keys on Keybase.",
        category="social",
        access_type="public_api",
        enabled=True,
        implementation_status="implemented",
        limitations=["Public cryptographic proofs only."],
    )

    @property
    def metadata(self) -> ModuleMetadata:
        return self._metadata

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        settings = get_settings()
        inv_id = (context or {}).get("investigation_id", "")
        observed_at = datetime.now(UTC)
        url = f"https://keybase.io/_/api/1.0/user/lookup.json?usernames={target}"
        headers = {"User-Agent": settings.user_agent, "Accept": "application/json"}
        fid = str(uuid.uuid4())
        base = {
            "id": fid,
            "investigation_id": inv_id,
            "module_id": self.metadata.id,
            "source_id": self.metadata.id,
            "source_name": self.metadata.source_name,
            "target_type": TargetType.username.value,
            "search_type": TargetType.username.value,
            "matched_identifier": target,
            "username": target,
            "observed_at": observed_at,
            "source_url": f"https://keybase.io/{target}",
            "profile_url": f"https://keybase.io/{target}",
            "limitations": self.metadata.limitations,
        }

        try:
            async with httpx.AsyncClient(
                timeout=httpx.Timeout(self.metadata.timeout, connect=5.0)
            ) as client:
                res = await client.get(url, headers=headers)

            if res.status_code == 200:
                body = res.json()
                them = body.get("them", [])
                if them and len(them) > 0 and them[0] is not None:
                    user_obj = them[0]
                    profile = user_obj.get("profile", {}) or {}
                    pictures = user_obj.get("pictures", {}) or {}
                    basics = user_obj.get("basics", {}) or {}
                    proofs_all = ((user_obj.get("proofs_summary") or {}).get("all")) or []
                    d_name = profile.get("full_name") or target
                    avatar_url = (pictures.get("primary") or {}).get("url")
                    ctime = basics.get("ctime")
                    created_iso = (
                        datetime.fromtimestamp(int(ctime), tz=UTC).strftime("%Y-%m-%d")
                        if isinstance(ctime, (int, float)) and ctime > 0
                        else None
                    )
                    linked_socials = [
                        {
                            "platform": str(p.get("proof_type") or "Link").title(),
                            "url": str(p.get("service_url") or ""),
                        }
                        for p in proofs_all
                        if isinstance(p, dict) and p.get("service_url")
                    ]
                    return [
                        {
                            **base,
                            "status": FindingStatus.found.value,
                            "source_status": SourceStatus.succeeded.value,
                            "verification_status": VerificationStatus.verified.value,
                            "display_name": d_name,
                            "title": f"Keybase profile '{target}' found",
                            "evidence": f"Confirmed public Keybase user at https://keybase.io/{target}. Full name: {d_name}.",
                            "confidence": Confidence.high.value,
                            "confidence_reasons": [
                                "HTTP 200 and verified Keybase cryptographic identity returned"
                            ],
                            "data": {
                                "id": user_obj.get("id"),
                                "display_name": d_name,
                                "full_name": d_name,
                                "avatar_url": avatar_url,
                                "bio": profile.get("bio"),
                                "location": profile.get("location"),
                                "created_at": created_iso,
                                "linked_socials": linked_socials or None,
                            },
                            "evidence_hash": compute_evidence_hash(url, 200, f"keybase:{target}"),
                        }
                    ]
                else:
                    return [
                        {
                            **base,
                            "status": FindingStatus.not_found.value,
                            "source_status": SourceStatus.no_match.value,
                            "verification_status": VerificationStatus.unverified.value,
                            "title": f"Keybase user '{target}' not found",
                            "evidence": f"Keybase API returned empty user record for '{target}'.",
                            "confidence": Confidence.medium.value,
                            "confidence_reasons": ["Keybase user directory lookup returned null"],
                            "data": {"result_empty": True},
                            "evidence_hash": compute_evidence_hash(url, 200, "not_found"),
                        }
                    ]
            else:
                return [
                    {
                        **base,
                        "status": FindingStatus.unknown.value,
                        "source_status": SourceStatus.error.value,
                        "title": f"Keybase returned status {res.status_code}",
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
                    "title": f"Keybase check failed for '{target}'",
                    "evidence": f"Network error: {type(exc).__name__}: {str(exc)}",
                    "confidence": Confidence.none.value,
                    "data": {"error": str(exc)},
                    "evidence_hash": compute_evidence_hash(url, None, f"error:{exc}"),
                }
            ]
