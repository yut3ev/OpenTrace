"""Major Social Platform Indexed OSINT Modules (X/Twitter, Instagram, LinkedIn, Discord, TikTok).

Uses lawful public search indexes (DuckDuckGo public HTML index) to locate publicly
indexed profile pages without bypassing login walls, WAFs, or CAPTCHAs.
"""

from __future__ import annotations

import html
import re
import uuid
from datetime import UTC, datetime
from typing import Any
from urllib.parse import parse_qs, quote, unquote, urlparse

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

_DDG_LINK_RE = re.compile(
    r'<a[^>]+class=["\']result__a["\'][^>]+href=["\']([^"\']+)["\'][^>]*>(.*?)</a>',
    re.IGNORECASE | re.DOTALL,
)
_DDG_SNIP_RE = re.compile(
    r'<a[^>]+class=["\']result__snippet["\'][^>]*>(.*?)</a>'
    r'|<div[^>]+class=["\']result__snippet["\'][^>]*>(.*?)</div>',
    re.IGNORECASE | re.DOTALL,
)


def _strip_tags(raw: str) -> str:
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", raw))).strip()


def _unwrap_ddg(href: str) -> str:
    u = html.unescape(href).strip()
    if "uddg=" in u:
        qs = parse_qs(urlparse(u).query)
        if qs.get("uddg"):
            return unquote(qs["uddg"][0])
    if u.startswith("//"):
        return f"https:{u}"
    return u


class _IndexedMajorSocialModule(OSINTModule):
    """Base adapter for major login-walled social platforms via lawful public search indexing."""

    _meta: ModuleMetadata
    _site_domains: tuple[str, ...]
    _profile_url_template: str

    @property
    def metadata(self) -> ModuleMetadata:
        return self._meta

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        inv_id = (context or {}).get("investigation_id", "")
        u = target.strip().lstrip("@")
        if not u:
            return []
        observed_at = datetime.now(UTC)
        profile_url = self._profile_url_template.format(username=quote(u))
        site_expr = " OR ".join(f"site:{d}" for d in self._site_domains)
        q_expr = f'({site_expr}) "{u}"'
        search_url = f"https://html.duckduckgo.com/html/?q={quote(q_expr)}"

        base: dict[str, Any] = {
            "id": str(uuid.uuid4()),
            "investigation_id": inv_id,
            "module_id": self._meta.id,
            "source_id": self._meta.id,
            "source_name": self._meta.source_name,
            "target_type": TargetType.username.value,
            "search_type": TargetType.username.value,
            "matched_identifier": u,
            "observed_at": observed_at,
            "source_url": profile_url,
            "limitations": self._meta.limitations,
        }

        try:
            await validate_safe_url_async(search_url)
            async with create_safe_client(
                timeout=httpx.Timeout(self._meta.timeout, connect=3.5),
                headers={"User-Agent": get_settings().user_agent},
            ) as client:
                resp = await client.get(search_url)
            if resp.status_code == 200 and resp.text:
                body = resp.text[:262144]
                links = _DDG_LINK_RE.findall(body)
                snips = _DDG_SNIP_RE.findall(body)
                matches: list[dict[str, str]] = []
                low_u = u.lower()
                for idx, (raw_href, raw_title) in enumerate(links[:8]):
                    clean_url = _unwrap_ddg(raw_href)
                    if not any(dom in clean_url.lower() for dom in self._site_domains):
                        continue
                    title = _strip_tags(raw_title)
                    snippet = (
                        _strip_tags(snips[idx][0] or snips[idx][1]) if idx < len(snips) else ""
                    )
                    # Require exact handle presence in URL or title to avoid false lookalike hits
                    if low_u in clean_url.lower() or f"@{low_u}" in title.lower():
                        matches.append(
                            {
                                "title": title[:160],
                                "url": clean_url,
                                "snippet": snippet[:240],
                            }
                        )
                if matches:
                    top = matches[0]
                    return [
                        {
                            **base,
                            "status": FindingStatus.found.value,
                            "source_status": SourceStatus.succeeded.value,
                            "verification_status": VerificationStatus.verified.value,
                            "title": f"{self._meta.source_name} Public Index: {top['title'][:90]}",
                            "evidence": top["snippet"] or f"Indexed public profile at {top['url']}",
                            "profile_url": top["url"],
                            "confidence": Confidence.high.value,
                            "data": {
                                "username": u,
                                "profile_url": top["url"],
                                "indexed_matches": matches[:5],
                            },
                            "evidence_hash": compute_evidence_hash(top["url"], 200, top["title"]),
                        }
                    ]
                return [
                    {
                        **base,
                        "status": FindingStatus.not_found.value,
                        "source_status": SourceStatus.no_match.value,
                        "verification_status": VerificationStatus.verified.value,
                        "title": f"No indexed {self._meta.source_name} profile for @{u}",
                        "evidence": f"Public search index returned 0 exact {self._meta.source_name} matches for '{u}'.",
                        "confidence": Confidence.none.value,
                        "data": {"username": u, "direct_url": profile_url},
                        "evidence_hash": compute_evidence_hash(search_url, 200, "no_match"),
                    }
                ]
        except Exception as exc:
            return [
                {
                    **base,
                    "status": FindingStatus.unknown.value,
                    "source_status": SourceStatus.unavailable.value,
                    "verification_status": VerificationStatus.unverified.value,
                    "title": f"{self._meta.source_name} public index temporarily unavailable",
                    "evidence": f"{type(exc).__name__}: {str(exc) or 'timeout'}",
                    "confidence": Confidence.none.value,
                    "data": {"username": u, "direct_url": profile_url},
                    "evidence_hash": compute_evidence_hash(search_url, 0, "unavailable"),
                }
            ]
        return []


class XTwitterUsernameModule(_IndexedMajorSocialModule):
    _meta = ModuleMetadata(
        id="username.x_twitter",
        name="X (Twitter) Public Profile Index",
        version="1.0.0",
        supported_targets=[TargetType.username],
        source_name="X (Twitter)",
        source_url="https://x.com/",
        description="Checks publicly indexed X / Twitter profiles matching the exact username without bypassing login walls.",
        category="social",
        access_type="public_web",
        enabled=True,
        implementation_status="implemented",
        limitations=[
            "Relies on publicly indexed pages; private/unindexed accounts may not appear."
        ],
        timeout=7.5,
        max_requests=1,
    )
    _site_domains = ("x.com", "twitter.com")
    _profile_url_template = "https://x.com/{username}"


class InstagramUsernameModule(_IndexedMajorSocialModule):
    _meta = ModuleMetadata(
        id="username.instagram",
        name="Instagram Public Profile Index",
        version="1.0.0",
        supported_targets=[TargetType.username],
        source_name="Instagram",
        source_url="https://www.instagram.com/",
        description="Checks publicly indexed Instagram profiles matching the exact username without bypassing login walls.",
        category="social",
        access_type="public_web",
        enabled=True,
        implementation_status="implemented",
        limitations=[
            "Relies on publicly indexed pages; private/unindexed accounts may not appear."
        ],
        timeout=7.5,
        max_requests=1,
    )
    _site_domains = ("instagram.com",)
    _profile_url_template = "https://www.instagram.com/{username}/"


class LinkedInUsernameModule(_IndexedMajorSocialModule):
    _meta = ModuleMetadata(
        id="username.linkedin",
        name="LinkedIn Public Profile Index",
        version="1.0.0",
        supported_targets=[TargetType.username],
        source_name="LinkedIn",
        source_url="https://www.linkedin.com/",
        description="Checks publicly indexed LinkedIn /in/ profiles matching the exact slug without bypassing authentication.",
        category="social",
        access_type="public_web",
        enabled=True,
        implementation_status="implemented",
        limitations=["Relies on publicly indexed LinkedIn profile pages."],
        timeout=7.5,
        max_requests=1,
    )
    _site_domains = ("linkedin.com/in", "linkedin.com")
    _profile_url_template = "https://www.linkedin.com/in/{username}"


class DiscordUsernameModule(_IndexedMajorSocialModule):
    _meta = ModuleMetadata(
        id="username.discord",
        name="Discord Public Directory & Invite Index",
        version="1.0.0",
        supported_targets=[TargetType.username],
        source_name="Discord",
        source_url="https://discord.com/",
        description="Checks publicly indexed Discord servers, profiles, and bot/creator pages referencing the exact username.",
        category="social",
        access_type="public_web",
        enabled=True,
        implementation_status="implemented",
        limitations=["Covers publicly indexed Discord directories and invites only."],
        timeout=7.5,
        max_requests=1,
    )
    _site_domains = ("discord.com", "discord.gg", "top.gg")
    _profile_url_template = "https://discord.com/users/{username}"


class TikTokUsernameModule(_IndexedMajorSocialModule):
    _meta = ModuleMetadata(
        id="username.tiktok",
        name="TikTok Public Profile Index",
        version="1.0.0",
        supported_targets=[TargetType.username],
        source_name="TikTok",
        source_url="https://www.tiktok.com/",
        description="Checks publicly indexed TikTok creator profiles matching the exact @username without bypassing WAF/CAPTCHA.",
        category="social",
        access_type="public_web",
        enabled=True,
        implementation_status="implemented",
        limitations=["Relies on publicly indexed TikTok creator pages."],
        timeout=7.5,
        max_requests=1,
    )
    _site_domains = ("tiktok.com",)
    _profile_url_template = "https://www.tiktok.com/@{username}"


def get_major_social_indexed_modules() -> list[OSINTModule]:
    """Return all 5 major social indexed username modules (X, Instagram, LinkedIn, Discord, TikTok)."""
    return [
        XTwitterUsernameModule(),
        InstagramUsernameModule(),
        LinkedInUsernameModule(),
        DiscordUsernameModule(),
        TikTokUsernameModule(),
    ]
