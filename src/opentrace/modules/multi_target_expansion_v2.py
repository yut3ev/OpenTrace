"""Verified Multi-Target OSINT Expansion Pack v2 (14 live public-API modules).

Covers Username (Crates.io, NuGet, WordPress.org, Gitee),
Full Name (Bluesky Actors, Apple iTunes/Podcasts, Wikimedia Commons Media, npm Maintainers),
Email (OpenPGP VKS, Hudson Rock Cavalier Infostealer Metadata, Internet Archive Mentions),
and Phone (Wikidata SPARQL P1329, Internet Archive Mentions, MENA/Global Area & Messaging Intel).
"""

from __future__ import annotations

import re
import uuid
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote, quote_plus

import httpx

from opentrace.api.schemas.common import (
    Confidence,
    FindingStatus,
    SourceStatus,
    TargetType,
    VerificationStatus,
)
from opentrace.core.evidence import compute_evidence_hash
from opentrace.core.ssrf import validate_safe_url_async
from opentrace.modules.base import ModuleMetadata, OSINTModule

_UA_DEFAULT = "OpenTrace-OSINT/1.0 (+https://github.com/yut3ev/OpenTrace)"


def _base_finding(
    mod: OSINTModule,
    target_type: TargetType,
    target: str,
    inv_id: str,
    source_url: str,
) -> dict[str, Any]:
    return {
        "id": str(uuid.uuid4()),
        "investigation_id": inv_id,
        "module_id": mod.metadata.id,
        "source_id": mod.metadata.id,
        "source_name": mod.metadata.source_name,
        "target_type": target_type.value,
        "search_type": target_type.value,
        "matched_identifier": target,
        "observed_at": datetime.now(UTC),
        "source_url": source_url,
        "limitations": mod.metadata.limitations,
    }


def _not_found(
    base: dict[str, Any], title: str, evidence: str, url: str, status_code: int = 404
) -> list[dict[str, Any]]:
    return [
        {
            **base,
            "status": FindingStatus.not_found.value,
            "source_status": SourceStatus.no_match.value,
            "verification_status": VerificationStatus.unverified.value,
            "title": title,
            "evidence": evidence,
            "confidence": Confidence.medium.value,
            "data": {"status_code": status_code},
            "evidence_hash": compute_evidence_hash(url, status_code, "not_found"),
        }
    ]


def _unavailable(
    base: dict[str, Any], title: str, evidence: str, url: str, status_code: int | None = None
) -> list[dict[str, Any]]:
    return [
        {
            **base,
            "status": FindingStatus.unknown.value,
            "source_status": SourceStatus.unavailable.value,
            "verification_status": VerificationStatus.unverified.value,
            "title": title,
            "evidence": evidence,
            "confidence": Confidence.none.value,
            "data": {"status_code": status_code},
            "evidence_hash": compute_evidence_hash(url, status_code, "unavailable"),
        }
    ]


# ============================================================================
# 1. USERNAME MODULES (4)
# ============================================================================


class CratesIoUsernameModule(OSINTModule):
    """Official Rust Crates.io developer profile & avatar lookup."""

    _metadata = ModuleMetadata(
        id="username.crates_io",
        name="Crates.io (Rust)",
        version="1.0.0",
        supported_targets=[TargetType.username],
        source_name="Crates.io",
        source_url="https://crates.io/users/{username}",
        description="Queries official Rust Crates.io registry API for developer profile, avatar, and linked GitHub.",
        category="developer",
        access_type="public_api",
        is_free=True,
        requires_api_key=False,
        timeout=8.0,
        limitations=["Covers Rust package authors registered on crates.io."],
    )

    @property
    def metadata(self) -> ModuleMetadata:
        return self._metadata

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        inv_id = str((context or {}).get("investigation_id") or "")
        clean = target.strip().lstrip("@")
        api_url = f"https://crates.io/api/v1/users/{quote(clean)}"
        profile_url = f"https://crates.io/users/{quote(clean)}"
        base = _base_finding(self, TargetType.username, clean, inv_id, profile_url)
        base["username"] = clean
        base["profile_url"] = profile_url
        try:
            await validate_safe_url_async(api_url)
            async with httpx.AsyncClient(
                timeout=httpx.Timeout(self.metadata.timeout, connect=3.5),
                headers={"User-Agent": _UA_DEFAULT, "Accept": "application/json"},
            ) as client:
                res = await client.get(api_url)
            if res.status_code == 200:
                u = (res.json() or {}).get("user") or {}
                if u.get("login"):
                    d_name = u.get("name") or u.get("login") or clean
                    gh_url = u.get("url")
                    linked = [{"platform": "GitHub", "url": gh_url}] if gh_url else None
                    return [
                        {
                            **base,
                            "status": FindingStatus.found.value,
                            "source_status": SourceStatus.succeeded.value,
                            "verification_status": VerificationStatus.verified.value,
                            "display_name": d_name,
                            "title": f"Crates.io Rust developer '{d_name}'",
                            "evidence": f"Verified Crates.io developer profile at {profile_url}.",
                            "confidence": Confidence.high.value,
                            "data": {
                                "account_id": u.get("id"),
                                "username": u.get("login"),
                                "display_name": d_name,
                                "avatar_url": u.get("avatar"),
                                "profile_url": profile_url,
                                "linked_socials": linked,
                            },
                            "evidence_hash": compute_evidence_hash(api_url, 200, f"crates:{clean}"),
                        }
                    ]
            if res.status_code == 404:
                return _not_found(
                    base, f"Crates.io user '{clean}' not found", "HTTP 404 Not Found.", api_url
                )
            return _unavailable(
                base,
                f"Crates.io returned HTTP {res.status_code}",
                "Upstream unavailable.",
                api_url,
                res.status_code,
            )
        except Exception as exc:
            return _unavailable(
                base, f"Crates.io check unavailable for '{clean}'", str(exc), api_url
            )


class NuGetUsernameModule(OSINTModule):
    """Official Microsoft NuGet .NET package owner lookup."""

    _metadata = ModuleMetadata(
        id="username.nuget_org",
        name="NuGet (.NET Registry)",
        version="1.0.0",
        supported_targets=[TargetType.username],
        source_name="NuGet",
        source_url="https://www.nuget.org/profiles/{username}",
        description="Queries official Microsoft NuGet search API for published .NET packages and download totals.",
        category="developer",
        access_type="public_api",
        is_free=True,
        requires_api_key=False,
        timeout=8.0,
        limitations=["Matches NuGet package owners with at least one public package."],
    )

    @property
    def metadata(self) -> ModuleMetadata:
        return self._metadata

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        inv_id = str((context or {}).get("investigation_id") or "")
        clean = target.strip().lstrip("@")
        api_url = f"https://azuresearch-usnc.nuget.org/query?q=owner:{quote(clean)}&take=6"
        profile_url = f"https://www.nuget.org/profiles/{quote(clean)}"
        base = _base_finding(self, TargetType.username, clean, inv_id, profile_url)
        base["username"] = clean
        base["profile_url"] = profile_url
        try:
            await validate_safe_url_async(api_url)
            async with httpx.AsyncClient(
                timeout=httpx.Timeout(self.metadata.timeout, connect=3.5),
                headers={"User-Agent": _UA_DEFAULT, "Accept": "application/json"},
            ) as client:
                res = await client.get(api_url)
            if res.status_code == 200:
                payload = res.json() or {}
                total = int(payload.get("totalHits") or 0)
                items = payload.get("data") or []
                if total > 0 and items:
                    pkg_names = [
                        p.get("id") for p in items[:6] if isinstance(p, dict) and p.get("id")
                    ]
                    downloads = sum(
                        int(p.get("totalDownloads") or 0) for p in items if isinstance(p, dict)
                    )
                    first = items[0] if isinstance(items[0], dict) else {}
                    authors = first.get("authors") or []
                    d_name = authors[0] if isinstance(authors, list) and authors else clean
                    proj_url = first.get("projectUrl")
                    return [
                        {
                            **base,
                            "status": FindingStatus.found.value,
                            "source_status": SourceStatus.succeeded.value,
                            "verification_status": VerificationStatus.verified.value,
                            "display_name": d_name,
                            "title": f"NuGet owner '{clean}' ({total} packages)",
                            "evidence": f"Found {total} public .NET package(s) on NuGet ({downloads:,} downloads).",
                            "confidence": Confidence.high.value,
                            "data": {
                                "username": clean,
                                "display_name": d_name,
                                "avatar_url": first.get("iconUrl"),
                                "bio": first.get("description"),
                                "packages_count": total,
                                "activity_score": downloads,
                                "top_packages": pkg_names,
                                "website": proj_url,
                                "profile_url": profile_url,
                            },
                            "evidence_hash": compute_evidence_hash(
                                api_url, 200, f"nuget:{clean}:{total}"
                            ),
                        }
                    ]
                return _not_found(
                    base, f"NuGet owner '{clean}' not found", "0 packages matched.", api_url, 200
                )
            return _unavailable(
                base,
                f"NuGet returned HTTP {res.status_code}",
                "Upstream unavailable.",
                api_url,
                res.status_code,
            )
        except Exception as exc:
            return _unavailable(base, f"NuGet check unavailable for '{clean}'", str(exc), api_url)


class WordPressOrgUsernameModule(OSINTModule):
    """Official WordPress.org plugin author directory API."""

    _metadata = ModuleMetadata(
        id="username.wordpress_org",
        name="WordPress.org Authors",
        version="1.0.0",
        supported_targets=[TargetType.username],
        source_name="WordPress.org",
        source_url="https://profiles.wordpress.org/{username}/",
        description="Queries official WordPress.org Plugin API for author plugins, installs, and homepages.",
        category="developer",
        access_type="public_api",
        is_free=True,
        requires_api_key=False,
        timeout=8.0,
        limitations=["Matches WordPress.org users with published public plugins."],
    )

    @property
    def metadata(self) -> ModuleMetadata:
        return self._metadata

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        inv_id = str((context or {}).get("investigation_id") or "")
        clean = target.strip().lstrip("@")
        api_url = (
            "https://api.wordpress.org/plugins/info/1.2/"
            f"?action=query_plugins&request[author]={quote(clean)}&request[per_page]=5"
        )
        profile_url = f"https://profiles.wordpress.org/{quote(clean)}/"
        base = _base_finding(self, TargetType.username, clean, inv_id, profile_url)
        base["username"] = clean
        base["profile_url"] = profile_url
        try:
            await validate_safe_url_async(api_url)
            async with httpx.AsyncClient(
                timeout=httpx.Timeout(self.metadata.timeout, connect=3.5),
                headers={"User-Agent": _UA_DEFAULT, "Accept": "application/json"},
            ) as client:
                res = await client.get(api_url)
            if res.status_code == 200:
                payload = res.json() or {}
                total = int((payload.get("info") or {}).get("results") or 0)
                plugins = payload.get("plugins") or []
                if total > 0 and plugins:
                    p_names = [
                        str(p.get("name"))
                        for p in plugins[:5]
                        if isinstance(p, dict) and p.get("name")
                    ]
                    first = plugins[0] if isinstance(plugins[0], dict) else {}
                    installs = sum(
                        int(p.get("active_installs") or 0) for p in plugins if isinstance(p, dict)
                    )
                    return [
                        {
                            **base,
                            "status": FindingStatus.found.value,
                            "source_status": SourceStatus.succeeded.value,
                            "verification_status": VerificationStatus.verified.value,
                            "display_name": clean,
                            "title": f"WordPress.org author '{clean}' ({total} plugins)",
                            "evidence": f"Published {total} WordPress.org plugin(s): {', '.join(p_names[:3])}.",
                            "confidence": Confidence.high.value,
                            "data": {
                                "username": clean,
                                "display_name": clean,
                                "packages_count": total,
                                "activity_score": installs,
                                "plugins": p_names,
                                "website": first.get("homepage") or None,
                                "profile_url": profile_url,
                            },
                            "evidence_hash": compute_evidence_hash(
                                api_url, 200, f"wp:{clean}:{total}"
                            ),
                        }
                    ]
                return _not_found(
                    base,
                    f"WordPress.org author '{clean}' not found",
                    "0 plugins found.",
                    api_url,
                    200,
                )
            return _unavailable(
                base,
                f"WordPress.org returned HTTP {res.status_code}",
                "Upstream unavailable.",
                api_url,
                res.status_code,
            )
        except Exception as exc:
            return _unavailable(
                base, f"WordPress.org check unavailable for '{clean}'", str(exc), api_url
            )


class GiteeUsernameModule(OSINTModule):
    """Official Gitee developer platform public API."""

    _metadata = ModuleMetadata(
        id="username.gitee_api",
        name="Gitee",
        version="1.0.0",
        supported_targets=[TargetType.username],
        source_name="Gitee",
        source_url="https://gitee.com/{username}",
        description="Queries Gitee public v5 API for developer profile, avatar, bio, followers, and repositories.",
        category="developer",
        access_type="public_api",
        is_free=True,
        requires_api_key=False,
        timeout=8.0,
        limitations=["Public Gitee user metadata only."],
    )

    @property
    def metadata(self) -> ModuleMetadata:
        return self._metadata

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        inv_id = str((context or {}).get("investigation_id") or "")
        clean = target.strip().lstrip("@")
        api_url = f"https://gitee.com/api/v5/users/{quote(clean)}"
        profile_url = f"https://gitee.com/{quote(clean)}"
        base = _base_finding(self, TargetType.username, clean, inv_id, profile_url)
        base["username"] = clean
        base["profile_url"] = profile_url
        try:
            await validate_safe_url_async(api_url)
            async with httpx.AsyncClient(
                timeout=httpx.Timeout(self.metadata.timeout, connect=3.5),
                headers={"User-Agent": _UA_DEFAULT, "Accept": "application/json"},
            ) as client:
                res = await client.get(api_url)
            if res.status_code == 200:
                u = res.json() or {}
                if u.get("login"):
                    d_name = u.get("name") or u.get("login") or clean
                    avatar = u.get("avatar_url")
                    if isinstance(avatar, str) and "no_portrait.png" in avatar:
                        avatar = None
                    return [
                        {
                            **base,
                            "status": FindingStatus.found.value,
                            "source_status": SourceStatus.succeeded.value,
                            "verification_status": VerificationStatus.verified.value,
                            "display_name": d_name,
                            "title": f"Gitee developer '{d_name}' (@{u.get('login')})",
                            "evidence": f"Confirmed public Gitee profile at {profile_url}.",
                            "confidence": Confidence.high.value,
                            "data": {
                                "account_id": u.get("id"),
                                "username": u.get("login"),
                                "display_name": d_name,
                                "avatar_url": avatar,
                                "bio": u.get("bio") or None,
                                "website": u.get("blog") or None,
                                "followers": u.get("followers"),
                                "following": u.get("following"),
                                "public_repos": u.get("public_repos"),
                                "created_at": str(u.get("created_at") or "")[:10] or None,
                                "profile_url": profile_url,
                            },
                            "evidence_hash": compute_evidence_hash(api_url, 200, f"gitee:{clean}"),
                        }
                    ]
            if res.status_code == 404:
                return _not_found(
                    base, f"Gitee user '{clean}' not found", "HTTP 404 Not Found.", api_url
                )
            return _unavailable(
                base,
                f"Gitee returned HTTP {res.status_code}",
                "Upstream unavailable.",
                api_url,
                res.status_code,
            )
        except Exception as exc:
            return _unavailable(base, f"Gitee check unavailable for '{clean}'", str(exc), api_url)


# ============================================================================
# 2. FULL NAME / PEOPLE MODULES (4)
# ============================================================================


class BlueskyPeopleSearchModule(OSINTModule):
    """Searches official Bluesky public social directory by full name."""

    _metadata = ModuleMetadata(
        id="people.bluesky_actors",
        name="Bluesky Social Directory",
        version="1.0.0",
        supported_targets=[TargetType.name],
        source_name="Bluesky",
        source_url="https://bsky.app",
        description="Searches public Bluesky social accounts by full name, returning handles, avatars, and bios.",
        category="people",
        access_type="public_api",
        is_free=True,
        requires_api_key=False,
        timeout=8.0,
        limitations=["Name matches are public candidates requiring manual corroboration."],
    )

    @property
    def metadata(self) -> ModuleMetadata:
        return self._metadata

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        inv_id = str((context or {}).get("investigation_id") or "")
        q = target.strip()
        api_url = f"https://public.api.bsky.app/xrpc/app.bsky.actor.searchActors?q={quote_plus(q)}&limit=6"
        base = _base_finding(
            self, TargetType.name, q, inv_id, f"https://bsky.app/search?q={quote_plus(q)}"
        )
        try:
            await validate_safe_url_async(api_url)
            async with httpx.AsyncClient(
                timeout=httpx.Timeout(self.metadata.timeout, connect=3.5),
                headers={"User-Agent": _UA_DEFAULT, "Accept": "application/json"},
            ) as client:
                res = await client.get(api_url)
            if res.status_code == 200:
                actors = (res.json() or {}).get("actors") or []
                if actors:
                    top = actors[0]
                    top_handle = top.get("handle") or ""
                    top_url = (
                        f"https://bsky.app/profile/{top_handle}"
                        if top_handle
                        else base["source_url"]
                    )
                    profiles = [
                        {
                            "display_name": a.get("displayName") or a.get("handle"),
                            "handle": a.get("handle"),
                            "bio": (a.get("description") or "")[:140],
                            "url": f"https://bsky.app/profile/{a.get('handle')}",
                        }
                        for a in actors[:6]
                        if isinstance(a, dict) and a.get("handle")
                    ]
                    return [
                        {
                            **base,
                            "status": FindingStatus.found.value,
                            "source_status": SourceStatus.succeeded.value,
                            "verification_status": VerificationStatus.candidate.value,
                            "display_name": top.get("displayName") or q,
                            "profile_url": top_url,
                            "title": f"Bluesky Social Matches for '{q}' ({len(profiles)})",
                            "evidence": f"Found {len(profiles)} public Bluesky account(s) matching '{q}'. Top: @{top_handle}.",
                            "confidence": Confidence.medium.value,
                            "data": {
                                "display_name": top.get("displayName") or q,
                                "username": top_handle,
                                "avatar_url": top.get("avatar"),
                                "bio": top.get("description"),
                                "total": len(profiles),
                                "matched_profiles": profiles,
                                "linked_socials": [
                                    {"platform": f"Bluesky @{p['handle']}", "url": p["url"]}
                                    for p in profiles[:5]
                                ],
                            },
                            "evidence_hash": compute_evidence_hash(
                                api_url, 200, f"bsky:{q}:{len(profiles)}"
                            ),
                        }
                    ]
                return _not_found(
                    base, f"No Bluesky accounts found for '{q}'", "0 actors matched.", api_url, 200
                )
            return _unavailable(
                base,
                f"Bluesky search returned HTTP {res.status_code}",
                "Upstream unavailable.",
                api_url,
                res.status_code,
            )
        except Exception as exc:
            return _unavailable(
                base, f"Bluesky people search unavailable for '{q}'", str(exc), api_url
            )


class ITunesMediaPersonModule(OSINTModule):
    """Searches Apple iTunes / Podcasts / Books / Artists public directory by full name."""

    _metadata = ModuleMetadata(
        id="people.itunes_media",
        name="Apple Podcasts & Media Directory",
        version="1.0.0",
        supported_targets=[TargetType.name],
        source_name="Apple iTunes / Podcasts",
        source_url="https://itunes.apple.com",
        description="Searches public Apple Podcasts, Audiobooks, Music, and Author listings by full name.",
        category="people",
        access_type="public_api",
        is_free=True,
        requires_api_key=False,
        timeout=8.0,
        limitations=["Covers published podcast hosts, authors, speakers, and musicians."],
    )

    @property
    def metadata(self) -> ModuleMetadata:
        return self._metadata

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        inv_id = str((context or {}).get("investigation_id") or "")
        q = target.strip()
        api_url = f"https://itunes.apple.com/search?term={quote_plus(q)}&limit=6"
        base = _base_finding(self, TargetType.name, q, inv_id, "https://podcasts.apple.com")
        try:
            await validate_safe_url_async(api_url)
            async with httpx.AsyncClient(
                timeout=httpx.Timeout(self.metadata.timeout, connect=3.5),
                headers={"User-Agent": _UA_DEFAULT, "Accept": "application/json"},
            ) as client:
                res = await client.get(api_url)
            if res.status_code == 200:
                items = (res.json() or {}).get("results") or []
                if items:
                    top = items[0]
                    entries = [
                        {
                            "title": it.get("collectionName") or it.get("trackName") or "Media",
                            "artist": it.get("artistName"),
                            "kind": it.get("kind") or it.get("wrapperType"),
                            "url": it.get("collectionViewUrl")
                            or it.get("trackViewUrl")
                            or it.get("artistViewUrl"),
                        }
                        for it in items[:6]
                        if isinstance(it, dict)
                    ]
                    top_url = entries[0].get("url") or "https://podcasts.apple.com"
                    return [
                        {
                            **base,
                            "status": FindingStatus.found.value,
                            "source_status": SourceStatus.succeeded.value,
                            "verification_status": VerificationStatus.candidate.value,
                            "source_url": top_url,
                            "display_name": top.get("artistName") or q,
                            "title": f"Apple Media / Podcasts Matches for '{q}' ({len(entries)})",
                            "evidence": f"Found {len(entries)} public podcast/book/media record(s) for '{q}'.",
                            "confidence": Confidence.medium.value,
                            "data": {
                                "display_name": top.get("artistName") or q,
                                "avatar_url": top.get("artworkUrl100"),
                                "total": len(entries),
                                "media_records": entries,
                            },
                            "evidence_hash": compute_evidence_hash(
                                api_url, 200, f"itunes:{q}:{len(entries)}"
                            ),
                        }
                    ]
                return _not_found(
                    base, f"No Apple Media records found for '{q}'", "0 results.", api_url, 200
                )
            return _unavailable(
                base,
                f"Apple iTunes API returned HTTP {res.status_code}",
                "Upstream unavailable.",
                api_url,
                res.status_code,
            )
        except Exception as exc:
            return _unavailable(
                base, f"Apple Media search unavailable for '{q}'", str(exc), api_url
            )


class WikimediaCommonsMediaModule(OSINTModule):
    """Searches Wikimedia Commons for public portraits, photos, and media files associated with a person."""

    _metadata = ModuleMetadata(
        id="people.wikimedia_commons_media",
        name="Wikimedia Commons Photos & Media",
        version="1.0.0",
        supported_targets=[TargetType.name],
        source_name="Wikimedia Commons",
        source_url="https://commons.wikimedia.org",
        description="Finds public-domain portraits, event photos, and media files referencing a person on Wikimedia Commons.",
        category="people",
        access_type="public_api",
        is_free=True,
        requires_api_key=False,
        timeout=8.0,
        limitations=["Covers notable individuals and public conference/media archives."],
    )

    @property
    def metadata(self) -> ModuleMetadata:
        return self._metadata

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        inv_id = str((context or {}).get("investigation_id") or "")
        q = target.strip()
        quoted_q = quote_plus(f'"{q}"')
        api_url = (
            "https://commons.wikimedia.org/w/api.php?action=query&list=search"
            f"&srsearch={quoted_q}&srnamespace=6&format=json&srlimit=6"
        )
        search_url = f"https://commons.wikimedia.org/w/index.php?search={quote_plus(q)}"
        base = _base_finding(self, TargetType.name, q, inv_id, search_url)
        try:
            await validate_safe_url_async(api_url)
            async with httpx.AsyncClient(
                timeout=httpx.Timeout(self.metadata.timeout, connect=3.5),
                headers={"User-Agent": _UA_DEFAULT, "Accept": "application/json"},
            ) as client:
                res = await client.get(api_url)
            if res.status_code == 200:
                q_obj = (res.json() or {}).get("query") or {}
                total = int((q_obj.get("searchinfo") or {}).get("totalhits") or 0)
                hits = q_obj.get("search") or []
                if total > 0 and hits:
                    files = [
                        {
                            "title": h.get("title"),
                            "url": f"https://commons.wikimedia.org/wiki/{quote(str(h.get('title') or '').replace(' ', '_'))}",
                            "timestamp": str(h.get("timestamp") or "")[:10],
                        }
                        for h in hits[:6]
                        if isinstance(h, dict) and h.get("title")
                    ]
                    return [
                        {
                            **base,
                            "status": FindingStatus.found.value,
                            "source_status": SourceStatus.succeeded.value,
                            "verification_status": VerificationStatus.verified.value,
                            "title": f"Wikimedia Commons Media for '{q}' ({total} files)",
                            "evidence": f"Found {total} public media file(s) referencing '{q}' on Wikimedia Commons.",
                            "confidence": Confidence.high.value,
                            "data": {
                                "display_name": q,
                                "total_hits": total,
                                "media_files": files,
                            },
                            "evidence_hash": compute_evidence_hash(
                                api_url, 200, f"wmc:{q}:{total}"
                            ),
                        }
                    ]
                return _not_found(
                    base, f"No Wikimedia Commons media for '{q}'", "0 files found.", api_url, 200
                )
            return _unavailable(
                base,
                f"Wikimedia Commons returned HTTP {res.status_code}",
                "Upstream unavailable.",
                api_url,
                res.status_code,
            )
        except Exception as exc:
            return _unavailable(
                base, f"Wikimedia Commons search unavailable for '{q}'", str(exc), api_url
            )


class NpmMaintainersNameModule(OSINTModule):
    """Searches official npm Registry for packages and maintainers matching a person's full name."""

    _metadata = ModuleMetadata(
        id="people.npm_maintainers",
        name="npm Package Authors",
        version="1.0.0",
        supported_targets=[TargetType.name],
        source_name="npm Registry",
        source_url="https://www.npmjs.com",
        description="Searches official npm Registry API for JavaScript/TypeScript packages and maintainer handles matching a name.",
        category="people",
        access_type="public_api",
        is_free=True,
        requires_api_key=False,
        timeout=8.0,
        limitations=["Matches public npm package authors and descriptions."],
    )

    @property
    def metadata(self) -> ModuleMetadata:
        return self._metadata

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        inv_id = str((context or {}).get("investigation_id") or "")
        q = target.strip()
        api_url = f"https://registry.npmjs.org/-/v1/search?text={quote_plus(q)}&size=6"
        base = _base_finding(
            self, TargetType.name, q, inv_id, f"https://www.npmjs.com/search?q={quote_plus(q)}"
        )
        try:
            await validate_safe_url_async(api_url)
            async with httpx.AsyncClient(
                timeout=httpx.Timeout(self.metadata.timeout, connect=3.5),
                headers={"User-Agent": _UA_DEFAULT, "Accept": "application/json"},
            ) as client:
                res = await client.get(api_url)
            if res.status_code == 200:
                payload = res.json() or {}
                total = int(payload.get("total") or 0)
                objs = payload.get("objects") or []
                if total > 0 and objs:
                    pkgs = []
                    handles: list[str] = []
                    for o in objs[:6]:
                        pkg = o.get("package") if isinstance(o, dict) else None
                        if isinstance(pkg, dict):
                            pkgs.append(
                                {
                                    "name": pkg.get("name"),
                                    "description": (pkg.get("description") or "")[:120],
                                    "url": (pkg.get("links") or {}).get("npm"),
                                }
                            )
                            for m in pkg.get("maintainers") or []:
                                if (
                                    isinstance(m, dict)
                                    and m.get("username")
                                    and m["username"] not in handles
                                ):
                                    handles.append(str(m["username"]))
                    return [
                        {
                            **base,
                            "status": FindingStatus.found.value,
                            "source_status": SourceStatus.succeeded.value,
                            "verification_status": VerificationStatus.candidate.value,
                            "title": f"npm Author Matches for '{q}' ({total} packages)",
                            "evidence": f"Found {total} public npm package(s) attributed to '{q}'.",
                            "confidence": Confidence.medium.value,
                            "data": {
                                "display_name": q,
                                "packages_count": total,
                                "handles": handles[:8],
                                "packages": pkgs,
                            },
                            "evidence_hash": compute_evidence_hash(
                                api_url, 200, f"npm_name:{q}:{total}"
                            ),
                        }
                    ]
                return _not_found(
                    base, f"No npm packages found for author '{q}'", "0 results.", api_url, 200
                )
            return _unavailable(
                base,
                f"npm Registry returned HTTP {res.status_code}",
                "Upstream unavailable.",
                api_url,
                res.status_code,
            )
        except Exception as exc:
            return _unavailable(base, f"npm author search unavailable for '{q}'", str(exc), api_url)


# ============================================================================
# 3. EMAIL MODULES (3)
# ============================================================================


class OpenPgpVksEmailModule(OSINTModule):
    """Official keys.openpgp.org Verified Key Server (VKS) lookup."""

    _metadata = ModuleMetadata(
        id="email.openpgp_vks",
        name="keys.openpgp.org Verified PGP",
        version="1.0.0",
        supported_targets=[TargetType.email],
        source_name="keys.openpgp.org",
        source_url="https://keys.openpgp.org",
        description="Queries official keys.openpgp.org VKS API for email-verified public OpenPGP cryptographic keys.",
        category="email",
        access_type="public_api",
        is_free=True,
        requires_api_key=False,
        timeout=8.0,
        limitations=[
            "Only returns keys whose owner explicitly verified their email on keys.openpgp.org."
        ],
    )

    @property
    def metadata(self) -> ModuleMetadata:
        return self._metadata

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        inv_id = str((context or {}).get("investigation_id") or "")
        email = target.strip().lower()
        api_url = f"https://keys.openpgp.org/vks/v1/by-email/{quote(email)}"
        base = _base_finding(self, TargetType.email, email, inv_id, api_url)
        try:
            await validate_safe_url_async(api_url)
            async with httpx.AsyncClient(
                timeout=httpx.Timeout(self.metadata.timeout, connect=3.5),
                headers={"User-Agent": _UA_DEFAULT},
            ) as client:
                res = await client.get(api_url)
            if res.status_code == 200 and "BEGIN PGP PUBLIC KEY BLOCK" in res.text:
                return [
                    {
                        **base,
                        "status": FindingStatus.found.value,
                        "source_status": SourceStatus.succeeded.value,
                        "verification_status": VerificationStatus.verified.value,
                        "title": f"Verified OpenPGP Key published for '{email}'",
                        "evidence": "Confirmed email-verified PGP public key block on keys.openpgp.org.",
                        "confidence": Confidence.high.value,
                        "data": {
                            "email": email,
                            "keyserver": "keys.openpgp.org",
                            "key_block_bytes": len(res.text),
                            "download_url": api_url,
                        },
                        "evidence_hash": compute_evidence_hash(api_url, 200, f"vks:{email}"),
                    }
                ]
            if res.status_code == 404:
                return _not_found(
                    base, f"No OpenPGP VKS key for '{email}'", "HTTP 404 Not Found.", api_url
                )
            return _unavailable(
                base,
                f"keys.openpgp.org returned HTTP {res.status_code}",
                "Upstream unavailable.",
                api_url,
                res.status_code,
            )
        except Exception as exc:
            return _unavailable(
                base, f"OpenPGP VKS lookup unavailable for '{email}'", str(exc), api_url
            )


class HudsonRockCavalierEmailModule(OSINTModule):
    """Official Hudson Rock Cavalier public OSINT infostealer exposure metadata check."""

    _metadata = ModuleMetadata(
        id="email.hudsonrock_cavalier",
        name="Hudson Rock Infostealer Intel",
        version="1.0.0",
        supported_targets=[TargetType.email],
        source_name="Hudson Rock Cavalier",
        source_url="https://www.hudsonrock.com/free-tools",
        description="Checks public Hudson Rock Cavalier OSINT API for infostealer exposure metadata (no passwords).",
        category="security",
        access_type="public_api",
        is_free=True,
        requires_api_key=False,
        timeout=9.0,
        limitations=[
            "Returns high-level exposure metadata only; never returns passwords or raw dumps."
        ],
    )

    @property
    def metadata(self) -> ModuleMetadata:
        return self._metadata

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        inv_id = str((context or {}).get("investigation_id") or "")
        email = target.strip().lower()
        api_url = f"https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-email?email={quote(email)}"
        base = _base_finding(
            self, TargetType.email, email, inv_id, "https://www.hudsonrock.com/free-tools"
        )
        try:
            await validate_safe_url_async(api_url)
            async with httpx.AsyncClient(
                timeout=httpx.Timeout(self.metadata.timeout, connect=4.0),
                headers={"User-Agent": _UA_DEFAULT, "Accept": "application/json"},
            ) as client:
                res = await client.get(api_url)
            if res.status_code == 200:
                payload = res.json() or {}
                stealers = payload.get("stealers") or []
                if isinstance(stealers, list) and len(stealers) > 0:
                    safe_records = [
                        {
                            "stealer_family": s.get("stealer_family") or s.get("malware_path"),
                            "date_compromised": str(s.get("date_compromised") or "")[:10],
                            "operating_system": s.get("operating_system"),
                            "antiviruses": s.get("antiviruses"),
                        }
                        for s in stealers[:5]
                        if isinstance(s, dict)
                    ]
                    return [
                        {
                            **base,
                            "status": FindingStatus.found.value,
                            "source_status": SourceStatus.succeeded.value,
                            "verification_status": VerificationStatus.verified.value,
                            "title": f"Infostealer Exposure Metadata ({len(stealers)} record(s))",
                            "evidence": f"Hudson Rock Cavalier reported {len(stealers)} historical infostealer log metadata record(s) for '{email}'.",
                            "confidence": Confidence.high.value,
                            "data": {
                                "email": email,
                                "breach_count": len(stealers),
                                "total_corporate_services": payload.get("total_corporate_services"),
                                "total_user_services": payload.get("total_user_services"),
                                "incidents": safe_records,
                                "is_safe_metadata_only": True,
                            },
                            "evidence_hash": compute_evidence_hash(
                                api_url, 200, f"hr:{email}:{len(stealers)}"
                            ),
                        }
                    ]
                return _not_found(
                    base,
                    f"No infostealer exposure found for '{email}'",
                    "Hudson Rock Cavalier reported 0 infostealer records.",
                    api_url,
                    200,
                )
            if res.status_code == 400:
                return _not_found(
                    base,
                    f"Reserved/unsearchable domain for '{email}'",
                    res.text[:120],
                    api_url,
                    400,
                )
            return _unavailable(
                base,
                f"Hudson Rock returned HTTP {res.status_code}",
                "Upstream unavailable.",
                api_url,
                res.status_code,
            )
        except Exception as exc:
            return _unavailable(
                base, f"Hudson Rock check unavailable for '{email}'", str(exc), api_url
            )


class InternetArchiveEmailModule(OSINTModule):
    """Searches Internet Archive (archive.org) public collections for email mentions & uploads."""

    _metadata = ModuleMetadata(
        id="email.internet_archive_mentions",
        name="Internet Archive Email Mentions",
        version="1.0.0",
        supported_targets=[TargetType.email],
        source_name="Internet Archive",
        source_url="https://archive.org",
        description="Searches public Internet Archive items, documents, and uploads mentioning the email address.",
        category="email",
        access_type="public_api",
        is_free=True,
        requires_api_key=False,
        timeout=9.0,
        limitations=["Covers public archive.org indexed items only."],
    )

    @property
    def metadata(self) -> ModuleMetadata:
        return self._metadata

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        inv_id = str((context or {}).get("investigation_id") or "")
        email = target.strip().lower()
        quoted_email = quote_plus(f'"{email}"')
        api_url = (
            "https://archive.org/advancedsearch.php"
            f"?q={quoted_email}&fl[]=identifier,title,creator,date,mediatype&rows=6&output=json"
        )
        base = _base_finding(
            self,
            TargetType.email,
            email,
            inv_id,
            f"https://archive.org/search?query={quote_plus(email)}",
        )
        try:
            await validate_safe_url_async(api_url)
            async with httpx.AsyncClient(
                timeout=httpx.Timeout(self.metadata.timeout, connect=4.0),
                headers={"User-Agent": _UA_DEFAULT, "Accept": "application/json"},
            ) as client:
                res = await client.get(api_url)
            if res.status_code == 200:
                resp_obj = (res.json() or {}).get("response") or {}
                total = int(resp_obj.get("numFound") or 0)
                docs = resp_obj.get("docs") or []
                if total > 0 and docs:
                    items = [
                        {
                            "title": d.get("title") or d.get("identifier"),
                            "creator": d.get("creator"),
                            "date": str(d.get("date") or "")[:10],
                            "url": f"https://archive.org/details/{d.get('identifier')}",
                        }
                        for d in docs[:6]
                        if isinstance(d, dict) and d.get("identifier")
                    ]
                    return [
                        {
                            **base,
                            "status": FindingStatus.found.value,
                            "source_status": SourceStatus.succeeded.value,
                            "verification_status": VerificationStatus.verified.value,
                            "title": f"Internet Archive Mentions for '{email}' ({total})",
                            "evidence": f"Found {total} public archive.org item(s) mentioning '{email}'.",
                            "confidence": Confidence.high.value,
                            "data": {
                                "email": email,
                                "total_hits": total,
                                "archive_items": items,
                            },
                            "evidence_hash": compute_evidence_hash(
                                api_url, 200, f"ia_email:{email}:{total}"
                            ),
                        }
                    ]
                return _not_found(
                    base,
                    f"No Internet Archive mentions for '{email}'",
                    "0 items matched.",
                    api_url,
                    200,
                )
            return _unavailable(
                base,
                f"Internet Archive returned HTTP {res.status_code}",
                "Upstream unavailable.",
                api_url,
                res.status_code,
            )
        except Exception as exc:
            return _unavailable(
                base, f"Internet Archive lookup unavailable for '{email}'", str(exc), api_url
            )


# ============================================================================
# 4. PHONE MODULES (3)
# ============================================================================


class WikidataPhoneOrgModule(OSINTModule):
    """Queries Wikidata SPARQL (property P1329) for official organization/institution phone numbers."""

    _metadata = ModuleMetadata(
        id="phone.wikidata_org_lookup",
        name="Wikidata Official Phone Registry",
        version="1.0.0",
        supported_targets=[TargetType.phone],
        source_name="Wikidata SPARQL",
        source_url="https://www.wikidata.org",
        description="Queries Wikidata property P1329 to identify public organizations, companies, or institutions registered with this phone number.",
        category="phone",
        access_type="public_api",
        is_free=True,
        requires_api_key=False,
        timeout=9.0,
        limitations=["Covers public entities and organizations listed in Wikidata only."],
    )

    @property
    def metadata(self) -> ModuleMetadata:
        return self._metadata

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        inv_id = str((context or {}).get("investigation_id") or "")
        e164 = target.strip()
        sparql = (
            "SELECT ?item ?itemLabel WHERE { "
            f'?item wdt:P1329 "{e164}". '
            'SERVICE wikibase:label { bd:serviceParam wikibase:language "en,ar". } '
            "} LIMIT 5"
        )
        api_url = f"https://query.wikidata.org/sparql?format=json&query={quote(sparql)}"
        base = _base_finding(self, TargetType.phone, e164, inv_id, "https://www.wikidata.org")
        try:
            await validate_safe_url_async(api_url)
            async with httpx.AsyncClient(
                timeout=httpx.Timeout(self.metadata.timeout, connect=4.0),
                headers={"User-Agent": _UA_DEFAULT, "Accept": "application/sparql-results+json"},
            ) as client:
                res = await client.get(api_url)
            if res.status_code == 200:
                bindings = ((res.json() or {}).get("results") or {}).get("bindings") or []
                if bindings:
                    entities = [
                        {
                            "name": (b.get("itemLabel") or {}).get("value"),
                            "url": (b.get("item") or {}).get("value"),
                        }
                        for b in bindings
                        if isinstance(b, dict)
                    ]
                    top = entities[0]
                    return [
                        {
                            **base,
                            "status": FindingStatus.found.value,
                            "source_status": SourceStatus.succeeded.value,
                            "verification_status": VerificationStatus.verified.value,
                            "source_url": top.get("url") or "https://www.wikidata.org",
                            "display_name": top.get("name") or e164,
                            "title": f"Wikidata Entity Phone Match: {top.get('name')}",
                            "evidence": f"Phone '{e164}' is officially registered on Wikidata (P1329) to {top.get('name')}.",
                            "confidence": Confidence.high.value,
                            "data": {
                                "phone": e164,
                                "display_name": top.get("name"),
                                "entities": entities,
                            },
                            "evidence_hash": compute_evidence_hash(
                                api_url, 200, f"wd_phone:{e164}"
                            ),
                        }
                    ]
                return _not_found(
                    base,
                    f"No Wikidata entity registered for '{e164}'",
                    "0 P1329 matches.",
                    api_url,
                    200,
                )
            return _unavailable(
                base,
                f"Wikidata SPARQL returned HTTP {res.status_code}",
                "Upstream unavailable.",
                api_url,
                res.status_code,
            )
        except Exception as exc:
            return _unavailable(
                base, f"Wikidata phone lookup unavailable for '{e164}'", str(exc), api_url
            )


class InternetArchivePhoneModule(OSINTModule):
    """Searches Internet Archive public documents & directories for phone number mentions."""

    _metadata = ModuleMetadata(
        id="phone.internet_archive_mentions",
        name="Internet Archive Phone Mentions",
        version="1.0.0",
        supported_targets=[TargetType.phone],
        source_name="Internet Archive",
        source_url="https://archive.org",
        description="Searches public archive.org PDFs, directories, and documents mentioning this phone number.",
        category="phone",
        access_type="public_api",
        is_free=True,
        requires_api_key=False,
        timeout=9.0,
        limitations=["Covers public archive.org indexed documents only."],
    )

    @property
    def metadata(self) -> ModuleMetadata:
        return self._metadata

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        inv_id = str((context or {}).get("investigation_id") or "")
        e164 = target.strip()
        digits = re.sub(r"\D", "", e164)
        query_expr = f'"{e164}" OR "{digits}"' if digits and digits != e164 else f'"{e164}"'
        api_url = (
            "https://archive.org/advancedsearch.php"
            f"?q={quote_plus(query_expr)}&fl[]=identifier,title,creator,date&rows=5&output=json"
        )
        base = _base_finding(
            self,
            TargetType.phone,
            e164,
            inv_id,
            f"https://archive.org/search?query={quote_plus(e164)}",
        )
        try:
            await validate_safe_url_async(api_url)
            async with httpx.AsyncClient(
                timeout=httpx.Timeout(self.metadata.timeout, connect=4.0),
                headers={"User-Agent": _UA_DEFAULT, "Accept": "application/json"},
            ) as client:
                res = await client.get(api_url)
            if res.status_code == 200:
                resp_obj = (res.json() or {}).get("response") or {}
                total = int(resp_obj.get("numFound") or 0)
                docs = resp_obj.get("docs") or []
                if total > 0 and docs:
                    items = [
                        {
                            "title": d.get("title") or d.get("identifier"),
                            "creator": d.get("creator"),
                            "date": str(d.get("date") or "")[:10],
                            "url": f"https://archive.org/details/{d.get('identifier')}",
                        }
                        for d in docs[:5]
                        if isinstance(d, dict) and d.get("identifier")
                    ]
                    return [
                        {
                            **base,
                            "status": FindingStatus.found.value,
                            "source_status": SourceStatus.succeeded.value,
                            "verification_status": VerificationStatus.candidate.value,
                            "title": f"Internet Archive Mentions for '{e164}' ({total})",
                            "evidence": f"Found {total} public archive.org document(s) containing '{e164}'.",
                            "confidence": Confidence.medium.value,
                            "data": {
                                "phone": e164,
                                "total_hits": total,
                                "archive_items": items,
                            },
                            "evidence_hash": compute_evidence_hash(
                                api_url, 200, f"ia_phone:{e164}:{total}"
                            ),
                        }
                    ]
                return _not_found(
                    base,
                    f"No Internet Archive mentions for '{e164}'",
                    "0 documents matched.",
                    api_url,
                    200,
                )
            return _unavailable(
                base,
                f"Internet Archive returned HTTP {res.status_code}",
                "Upstream unavailable.",
                api_url,
                res.status_code,
            )
        except Exception as exc:
            return _unavailable(
                base, f"Internet Archive phone lookup unavailable for '{e164}'", str(exc), api_url
            )


class MenaCityMessagingIntelModule(OSINTModule):
    """Expanded MENA & Global city/governorate area resolver + direct messaging & directory pivots."""

    _metadata = ModuleMetadata(
        id="phone.mena_city_area_intel",
        name="MENA & Global City / Messaging Intel",
        version="1.0.0",
        supported_targets=[TargetType.phone],
        source_name="MENA Telecom & Messaging Pivot",
        source_url="https://wa.me",
        description="Resolves MENA governorate/city codes (Egypt, KSA, UAE, Kuwait, Qatar, Jordan, Morocco) and builds direct WhatsApp, Telegram, Viber & Signal verification pivots.",
        category="phone",
        access_type="local_analysis",
        is_free=True,
        requires_api_key=False,
        timeout=4.0,
        max_requests=0,
        limitations=["Area prefix reflects original allocation prior to number portability."],
    )

    @property
    def metadata(self) -> ModuleMetadata:
        return self._metadata

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        inv_id = str((context or {}).get("investigation_id") or "")
        e164 = target.strip()
        digits = re.sub(r"\D", "", e164)
        base = _base_finding(self, TargetType.phone, e164, inv_id, f"https://wa.me/{digits}")

        region_label = "International"
        carrier_or_city = "Unmapped local prefix"
        line_kind = "Mobile / Standard"

        eg_map = {
            "2010": ("Egypt", "Vodafone Egypt (Mobile)", "Mobile"),
            "2011": ("Egypt", "e& Egypt / Etisalat (Mobile)", "Mobile"),
            "2012": ("Egypt", "Orange Egypt (Mobile)", "Mobile"),
            "2015": ("Egypt", "WE / Telecom Egypt (Mobile)", "Mobile"),
            "202": ("Egypt", "Cairo & Giza Governorate (Landline)", "Fixed Line"),
            "203": ("Egypt", "Alexandria Governorate (Landline)", "Fixed Line"),
            "2050": ("Egypt", "Dakahlia / Mansoura (Landline)", "Fixed Line"),
            "2055": ("Egypt", "Sharqia / Zagazig (Landline)", "Fixed Line"),
            "2062": ("Egypt", "Suez (Landline)", "Fixed Line"),
            "2064": ("Egypt", "Ismailia (Landline)", "Fixed Line"),
            "2066": ("Egypt", "Port Said (Landline)", "Fixed Line"),
            "2088": ("Egypt", "Assiut (Landline)", "Fixed Line"),
            "2095": ("Egypt", "Luxor (Landline)", "Fixed Line"),
            "2097": ("Egypt", "Aswan (Landline)", "Fixed Line"),
        }
        gcc_map = {
            "96650": ("Saudi Arabia", "STC (Mobile)", "Mobile"),
            "96653": ("Saudi Arabia", "STC (Mobile)", "Mobile"),
            "96655": ("Saudi Arabia", "STC (Mobile)", "Mobile"),
            "96654": ("Saudi Arabia", "Mobily (Mobile)", "Mobile"),
            "96656": ("Saudi Arabia", "Mobily (Mobile)", "Mobile"),
            "96658": ("Saudi Arabia", "Zain KSA (Mobile)", "Mobile"),
            "96659": ("Saudi Arabia", "Zain KSA (Mobile)", "Mobile"),
            "96611": ("Saudi Arabia", "Riyadh Region (Landline)", "Fixed Line"),
            "96612": ("Saudi Arabia", "Makkah / Jeddah Region (Landline)", "Fixed Line"),
            "96613": ("Saudi Arabia", "Eastern Province / Dammam (Landline)", "Fixed Line"),
            "97150": ("UAE", "e& / Etisalat UAE (Mobile)", "Mobile"),
            "97156": ("UAE", "e& / Etisalat UAE (Mobile)", "Mobile"),
            "97152": ("UAE", "du UAE (Mobile)", "Mobile"),
            "97155": ("UAE", "du UAE (Mobile)", "Mobile"),
            "97158": ("UAE", "du UAE (Mobile)", "Mobile"),
            "9714": ("UAE", "Dubai (Landline)", "Fixed Line"),
            "9712": ("UAE", "Abu Dhabi (Landline)", "Fixed Line"),
            "965": ("Kuwait", "Kuwait National Plan", "Mobile / Fixed"),
            "974": ("Qatar", "Qatar (Ooredoo / Vodafone)", "Mobile / Fixed"),
            "9627": ("Jordan", "Jordan Mobile (Zain / Orange / Umniah)", "Mobile"),
            "2126": ("Morocco", "Morocco Mobile (IAM / Orange / inwi)", "Mobile"),
            "2127": ("Morocco", "Morocco Mobile (IAM / Orange / inwi)", "Mobile"),
        }

        combined = {**eg_map, **gcc_map}
        for pref in sorted(combined.keys(), key=len, reverse=True):
            if digits.startswith(pref):
                region_label, carrier_or_city, line_kind = combined[pref]
                break

        messaging_links = {
            "WhatsApp Direct": f"https://wa.me/{digits}",
            "Telegram Direct": f"https://t.me/+{digits}",
            "Viber Contact": f"viber://chat?number=%2B{digits}",
            "Google Web Mentions": f"https://www.google.com/search?q=%22{quote(e164)}%22",
        }

        return [
            {
                **base,
                "status": FindingStatus.found.value,
                "source_status": SourceStatus.succeeded.value,
                "verification_status": VerificationStatus.verified.value,
                "title": f"{region_label}: {carrier_or_city}",
                "evidence": f"Resolved prefix for {e164}: {region_label} — {carrier_or_city} ({line_kind}). Direct messaging pivots generated.",
                "confidence": Confidence.high.value,
                "data": {
                    "phone": e164,
                    "country": region_label,
                    "carrier": carrier_or_city,
                    "line_type": line_kind,
                    "messaging_links": messaging_links,
                },
                "evidence_hash": compute_evidence_hash(f"mena:{digits}", 200, carrier_or_city),
            }
        ]


def get_multi_target_expansion_v2_modules() -> list[OSINTModule]:
    """Return all 14 verified v2 expansion modules across Username, Name, Email, and Phone."""
    return [
        # Username (4)
        CratesIoUsernameModule(),
        NuGetUsernameModule(),
        WordPressOrgUsernameModule(),
        GiteeUsernameModule(),
        # Full Name / People (4)
        BlueskyPeopleSearchModule(),
        ITunesMediaPersonModule(),
        WikimediaCommonsMediaModule(),
        NpmMaintainersNameModule(),
        # Email (3)
        OpenPgpVksEmailModule(),
        HudsonRockCavalierEmailModule(),
        InternetArchiveEmailModule(),
        # Phone (3)
        WikidataPhoneOrgModule(),
        InternetArchivePhoneModule(),
        MenaCityMessagingIntelModule(),
    ]
