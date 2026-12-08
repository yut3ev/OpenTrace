"""People & Full Name Expansion Pack: 8 live public-API OSINT modules (GitHub Fullname, Stack Overflow Users, Hacker News, TVMaze Directory, MusicBrainz, Arabic Wikipedia, Internet Archive Creator, Wikidata Social Resolver)."""

from __future__ import annotations

import html
import re
import uuid
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote

import httpx

from opentrace.api.schemas.common import (
    Confidence,
    FindingStatus,
    SourceStatus,
    TargetType,
    VerificationStatus,
)
from opentrace.core.evidence import compute_evidence_hash
from opentrace.core.ssrf import create_safe_client, validate_safe_url_async
from opentrace.modules.base import ModuleMetadata, OSINTModule

_OSINT_UA = "OpenTrace-OSINT/1.0 (https://github.com/yut3ev/OpenTrace; public-osint)"


def _strip_tags(raw: str) -> str:
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", raw))).strip()


def _n_finding(
    mod: OSINTModule,
    target: str,
    inv_id: str,
    url: str,
    status: FindingStatus,
    src_status: SourceStatus,
    title: str,
    evidence: str,
    conf: Confidence,
    data: dict[str, Any],
    profile_url: str | None = None,
) -> dict[str, Any]:
    return {
        "id": str(uuid.uuid4()),
        "investigation_id": inv_id,
        "module_id": mod.metadata.id,
        "source_id": mod.metadata.id,
        "source_name": mod.metadata.source_name,
        "target_type": TargetType.name.value,
        "search_type": TargetType.name.value,
        "matched_identifier": target,
        "observed_at": datetime.now(UTC),
        "status": status.value,
        "source_status": src_status.value,
        "verification_status": (
            VerificationStatus.verified.value
            if status in (FindingStatus.found, FindingStatus.not_found)
            else VerificationStatus.unverified.value
        ),
        "title": title,
        "evidence": evidence,
        "source_url": url,
        "profile_url": profile_url or url,
        "confidence": conf.value,
        "data": data,
        "evidence_hash": compute_evidence_hash(
            url, 200 if status == FindingStatus.found else 404, title
        ),
    }


class PeopleGitHubFullnameModule(OSINTModule):
    _metadata = ModuleMetadata(
        id="people.github_fullname",
        name="GitHub Developer Full-Name Search",
        version="1.0.0",
        supported_targets=[TargetType.name],
        source_name="GitHub",
        source_url="https://github.com/",
        description="Searches public GitHub accounts by full name to discover developer handles and avatars.",
        category="developer",
        access_type="public_api",
        enabled=True,
        implementation_status="implemented",
        timeout=6.5,
        max_requests=1,
    )

    @property
    def metadata(self) -> ModuleMetadata:
        return self._metadata

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        inv_id = (context or {}).get("investigation_id", "")
        name = target.strip()
        q = f'"{name}" in:fullname'
        url = f"https://api.github.com/search/users?q={quote(q)}&per_page=5"
        try:
            await validate_safe_url_async(url)
            async with create_safe_client(
                timeout=httpx.Timeout(6.5, connect=3.0),
                headers={"User-Agent": _OSINT_UA, "Accept": "application/vnd.github+json"},
            ) as client:
                r = await client.get(url)
            if r.status_code == 200:
                items = r.json().get("items") or []
                if items:
                    top = items[0]
                    prof = str(top.get("html_url") or "")
                    handles = [
                        str(i.get("login"))
                        for i in items[:5]
                        if isinstance(i, dict) and i.get("login")
                    ]
                    return [
                        _n_finding(
                            self,
                            name,
                            inv_id,
                            url,
                            FindingStatus.found,
                            SourceStatus.succeeded,
                            f"GitHub Full-Name: {len(handles)} account(s) matched",
                            f"Top handle: @{handles[0]} | Matches: {', '.join(handles)}",
                            Confidence.high,
                            {"name": name, "handles": handles, "avatar_url": top.get("avatar_url")},
                            prof,
                        )
                    ]
                return [
                    _n_finding(
                        self,
                        name,
                        inv_id,
                        url,
                        FindingStatus.not_found,
                        SourceStatus.no_match,
                        f"No GitHub user matched '{name}'",
                        "0 exact fullname matches",
                        Confidence.none,
                        {"name": name},
                    )
                ]
        except Exception as exc:
            return [
                _n_finding(
                    self,
                    name,
                    inv_id,
                    url,
                    FindingStatus.unknown,
                    SourceStatus.unavailable,
                    "GitHub fullname search unavailable",
                    f"{type(exc).__name__}",
                    Confidence.none,
                    {"name": name},
                )
            ]
        return []


class PeopleStackExchangeUsersModule(OSINTModule):
    _metadata = ModuleMetadata(
        id="people.stackexchange_users",
        name="Stack Overflow Developer Directory",
        version="1.0.0",
        supported_targets=[TargetType.name],
        source_name="Stack Overflow",
        source_url="https://stackoverflow.com/",
        description="Queries StackExchange public v2.3 API for Stack Overflow developer profiles matching the person's full name, reputation, location, and website.",
        category="developer",
        access_type="public_api",
        enabled=True,
        implementation_status="implemented",
        timeout=6.0,
        max_requests=1,
    )

    @property
    def metadata(self) -> ModuleMetadata:
        return self._metadata

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        inv_id = (context or {}).get("investigation_id", "")
        name = target.strip()
        url = (
            f"https://api.stackexchange.com/2.3/users?inname={quote(name)}"
            "&site=stackoverflow&pagesize=5&sort=reputation&order=desc"
        )
        try:
            await validate_safe_url_async(url)
            async with create_safe_client(
                timeout=httpx.Timeout(6.0, connect=3.0), headers={"User-Agent": _OSINT_UA}
            ) as client:
                r = await client.get(url)
            if r.status_code == 200:
                items = r.json().get("items") or []
                if isinstance(items, list) and items:
                    top = items[0]
                    prof = str(top.get("link") or "https://stackoverflow.com/")
                    rep = int(top.get("reputation") or 0)
                    loc = str(top.get("location") or "")
                    return [
                        _n_finding(
                            self,
                            name,
                            inv_id,
                            url,
                            FindingStatus.found,
                            SourceStatus.succeeded,
                            f"Stack Overflow: {top.get('display_name', name)} ({rep:,} rep)",
                            f"Matched {len(items)} developer(s)"
                            + (f" | Location: {loc}" if loc else ""),
                            Confidence.high,
                            {
                                "name": name,
                                "display_name": top.get("display_name"),
                                "reputation": rep,
                                "location": loc,
                                "website_url": top.get("website_url"),
                                "avatar_url": top.get("profile_image"),
                                "total": len(items),
                            },
                            prof,
                        )
                    ]
                return [
                    _n_finding(
                        self,
                        name,
                        inv_id,
                        url,
                        FindingStatus.not_found,
                        SourceStatus.no_match,
                        f"No Stack Overflow user matched '{name}'",
                        "0 results",
                        Confidence.none,
                        {"name": name},
                    )
                ]
        except Exception as exc:
            return [
                _n_finding(
                    self,
                    name,
                    inv_id,
                    url,
                    FindingStatus.unknown,
                    SourceStatus.unavailable,
                    "StackExchange API unavailable",
                    f"{type(exc).__name__}",
                    Confidence.none,
                    {"name": name},
                )
            ]
        return []


class PeopleHackerNewsMentionsModule(OSINTModule):
    _metadata = ModuleMetadata(
        id="people.hackernews_mentions",
        name="Hacker News Public Mentions (Algolia)",
        version="1.0.0",
        supported_targets=[TargetType.name],
        source_name="Hacker News",
        source_url="https://news.ycombinator.com/",
        description="Queries Hacker News Algolia public API for stories, interviews, and comments citing the person's full name.",
        category="news",
        access_type="public_api",
        enabled=True,
        implementation_status="implemented",
        timeout=6.0,
        max_requests=1,
    )

    @property
    def metadata(self) -> ModuleMetadata:
        return self._metadata

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        inv_id = (context or {}).get("investigation_id", "")
        name = target.strip()
        q = f'"{name}"'
        url = f"https://hn.algolia.com/api/v1/search?query={quote(q)}&hitsPerPage=5"
        try:
            await validate_safe_url_async(url)
            async with create_safe_client(
                timeout=httpx.Timeout(6.0, connect=3.0), headers={"User-Agent": _OSINT_UA}
            ) as client:
                r = await client.get(url)
            if r.status_code == 200:
                js = r.json()
                hits = js.get("hits") or []
                total = int(js.get("nbHits") or len(hits))
                if hits:
                    top = hits[0]
                    hn_url = f"https://news.ycombinator.com/item?id={top.get('objectID', '')}"
                    return [
                        _n_finding(
                            self,
                            name,
                            inv_id,
                            url,
                            FindingStatus.found,
                            SourceStatus.succeeded,
                            f"Hacker News: {total:,} mention(s) of '{name}'",
                            str(top.get("title") or top.get("story_title") or "HN Story")[:160],
                            Confidence.high,
                            {"name": name, "total_hits": total, "top_url": hn_url},
                            hn_url,
                        )
                    ]
                return [
                    _n_finding(
                        self,
                        name,
                        inv_id,
                        url,
                        FindingStatus.not_found,
                        SourceStatus.no_match,
                        f"No Hacker News mentions for '{name}'",
                        "0 hits",
                        Confidence.none,
                        {"name": name},
                    )
                ]
        except Exception as exc:
            return [
                _n_finding(
                    self,
                    name,
                    inv_id,
                    url,
                    FindingStatus.unknown,
                    SourceStatus.unavailable,
                    "Hacker News search unavailable",
                    f"{type(exc).__name__}",
                    Confidence.none,
                    {"name": name},
                )
            ]
        return []


class PeopleTvMazeDirectoryModule(OSINTModule):
    _metadata = ModuleMetadata(
        id="people.tvmaze_directory",
        name="TVMaze People & Media Directory",
        version="1.0.0",
        supported_targets=[TargetType.name],
        source_name="TVMaze",
        source_url="https://www.tvmaze.com/",
        description="Queries TVMaze open media directory API for public figures, presenters, actors, country, birthday, and portrait.",
        category="media",
        access_type="public_api",
        enabled=True,
        implementation_status="implemented",
        timeout=6.0,
        max_requests=1,
    )

    @property
    def metadata(self) -> ModuleMetadata:
        return self._metadata

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        inv_id = (context or {}).get("investigation_id", "")
        name = target.strip()
        url = f"https://api.tvmaze.com/search/people?q={quote(name)}"
        try:
            await validate_safe_url_async(url)
            async with create_safe_client(
                timeout=httpx.Timeout(6.0, connect=3.0), headers={"User-Agent": _OSINT_UA}
            ) as client:
                r = await client.get(url)
            if r.status_code == 200:
                rows = r.json()
                if isinstance(rows, list) and rows and isinstance(rows[0], dict):
                    p = rows[0].get("person")
                    if isinstance(p, dict) and p.get("name"):
                        country = (
                            str((p.get("country") or {}).get("name") or "")
                            if isinstance(p.get("country"), dict)
                            else ""
                        )
                        img = (
                            (p.get("image") or {}).get("medium")
                            if isinstance(p.get("image"), dict)
                            else None
                        )
                        bday = str(p.get("birthday") or "")
                        prof = str(p.get("url") or "https://www.tvmaze.com/")
                        return [
                            _n_finding(
                                self,
                                name,
                                inv_id,
                                url,
                                FindingStatus.found,
                                SourceStatus.succeeded,
                                f"TVMaze: {p.get('name')}" + (f" ({country})" if country else ""),
                                f"Matched {len(rows)} record(s) | Born: {bday or '—'} | Gender: {p.get('gender') or '—'}",
                                Confidence.medium,
                                {
                                    "name": p.get("name"),
                                    "country": country,
                                    "birthday": bday,
                                    "avatar_url": img,
                                    "total": len(rows),
                                },
                                prof,
                            )
                        ]
                return [
                    _n_finding(
                        self,
                        name,
                        inv_id,
                        url,
                        FindingStatus.not_found,
                        SourceStatus.no_match,
                        f"No TVMaze person record for '{name}'",
                        "0 records",
                        Confidence.none,
                        {"name": name},
                    )
                ]
        except Exception as exc:
            return [
                _n_finding(
                    self,
                    name,
                    inv_id,
                    url,
                    FindingStatus.unknown,
                    SourceStatus.unavailable,
                    "TVMaze API unavailable",
                    f"{type(exc).__name__}",
                    Confidence.none,
                    {"name": name},
                )
            ]
        return []


class PeopleMusicBrainzArtistModule(OSINTModule):
    _metadata = ModuleMetadata(
        id="people.musicbrainz_artist",
        name="MusicBrainz Artist & Creator Directory",
        version="1.0.0",
        supported_targets=[TargetType.name],
        source_name="MusicBrainz",
        source_url="https://musicbrainz.org/",
        description="Queries MusicBrainz open music encyclopedia for artists, producers, composers, country, and active years.",
        category="media",
        access_type="public_api",
        enabled=True,
        implementation_status="implemented",
        timeout=6.0,
        max_requests=1,
    )

    @property
    def metadata(self) -> ModuleMetadata:
        return self._metadata

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        inv_id = (context or {}).get("investigation_id", "")
        name = target.strip()
        q = f'artist:"{name}"'
        url = f"https://musicbrainz.org/ws/2/artist/?query={quote(q)}&fmt=json&limit=5"
        try:
            await validate_safe_url_async(url)
            async with create_safe_client(
                timeout=httpx.Timeout(6.0, connect=3.0),
                headers={"User-Agent": _OSINT_UA, "Accept": "application/json"},
            ) as client:
                r = await client.get(url)
            if r.status_code == 200:
                artists = r.json().get("artists") or []
                if artists and isinstance(artists[0], dict):
                    a0 = artists[0]
                    mbid = str(a0.get("id") or "")
                    prof = f"https://musicbrainz.org/artist/{mbid}"
                    return [
                        _n_finding(
                            self,
                            name,
                            inv_id,
                            url,
                            FindingStatus.found,
                            SourceStatus.succeeded,
                            f"MusicBrainz: {a0.get('name')} ({a0.get('country') or 'Global'})",
                            f"Type: {a0.get('type') or 'Artist'} | Disambiguation: {a0.get('disambiguation') or '—'}",
                            Confidence.medium,
                            {"name": a0.get("name"), "mbid": mbid, "country": a0.get("country")},
                            prof,
                        )
                    ]
                return [
                    _n_finding(
                        self,
                        name,
                        inv_id,
                        url,
                        FindingStatus.not_found,
                        SourceStatus.no_match,
                        f"No MusicBrainz artist for '{name}'",
                        "0 matches",
                        Confidence.none,
                        {"name": name},
                    )
                ]
        except Exception as exc:
            return [
                _n_finding(
                    self,
                    name,
                    inv_id,
                    url,
                    FindingStatus.unknown,
                    SourceStatus.unavailable,
                    "MusicBrainz API unavailable",
                    f"{type(exc).__name__}",
                    Confidence.none,
                    {"name": name},
                )
            ]
        return []


class PeopleArabicWikipediaModule(OSINTModule):
    _metadata = ModuleMetadata(
        id="people.arabic_wikipedia",
        name="Arabic Wikipedia Public Encyclopedia",
        version="1.0.0",
        supported_targets=[TargetType.name],
        source_name="Arabic Wikipedia",
        source_url="https://ar.wikipedia.org/",
        description="Searches Arabic Wikipedia (ar.wikipedia.org) for biographical and public figure articles matching Arabic or English names.",
        category="public_records",
        access_type="public_api",
        enabled=True,
        implementation_status="implemented",
        timeout=6.0,
        max_requests=1,
    )

    @property
    def metadata(self) -> ModuleMetadata:
        return self._metadata

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        inv_id = (context or {}).get("investigation_id", "")
        name = target.strip()
        url = f"https://ar.wikipedia.org/w/api.php?action=query&list=search&srsearch={quote(name)}&format=json&srlimit=5"
        try:
            await validate_safe_url_async(url)
            async with create_safe_client(
                timeout=httpx.Timeout(6.0, connect=3.0), headers={"User-Agent": _OSINT_UA}
            ) as client:
                r = await client.get(url)
            if r.status_code == 200:
                hits = ((r.json().get("query") or {}).get("search")) or []
                if hits and isinstance(hits[0], dict):
                    top = hits[0]
                    t_str = str(top.get("title") or name)
                    prof = f"https://ar.wikipedia.org/wiki/{quote(t_str.replace(' ', '_'))}"
                    return [
                        _n_finding(
                            self,
                            name,
                            inv_id,
                            url,
                            FindingStatus.found,
                            SourceStatus.succeeded,
                            f"Arabic Wikipedia: {t_str}",
                            _strip_tags(str(top.get("snippet") or ""))[:200],
                            Confidence.high,
                            {"name": name, "article_title": t_str, "total_hits": len(hits)},
                            prof,
                        )
                    ]
                return [
                    _n_finding(
                        self,
                        name,
                        inv_id,
                        url,
                        FindingStatus.not_found,
                        SourceStatus.no_match,
                        f"No Arabic Wikipedia article for '{name}'",
                        "0 hits",
                        Confidence.none,
                        {"name": name},
                    )
                ]
        except Exception as exc:
            return [
                _n_finding(
                    self,
                    name,
                    inv_id,
                    url,
                    FindingStatus.unknown,
                    SourceStatus.unavailable,
                    "Arabic Wikipedia unavailable",
                    f"{type(exc).__name__}",
                    Confidence.none,
                    {"name": name},
                )
            ]
        return []


class PeopleInternetArchiveCreatorModule(OSINTModule):
    _metadata = ModuleMetadata(
        id="people.internet_archive_creator",
        name="Internet Archive Author & Creator Index",
        version="1.0.0",
        supported_targets=[TargetType.name],
        source_name="Internet Archive",
        source_url="https://archive.org/",
        description="Queries Internet Archive Advanced Search for books, audio, videos, and public documents authored by the person.",
        category="archives",
        access_type="public_api",
        enabled=True,
        implementation_status="implemented",
        timeout=7.0,
        max_requests=1,
    )

    @property
    def metadata(self) -> ModuleMetadata:
        return self._metadata

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        inv_id = (context or {}).get("investigation_id", "")
        name = target.strip()
        q = f'creator:("{name}")'
        url = f"https://archive.org/advancedsearch.php?q={quote(q)}&fl[]=identifier&fl[]=title&fl[]=mediatype&fl[]=year&rows=5&output=json"
        try:
            await validate_safe_url_async(url)
            async with create_safe_client(
                timeout=httpx.Timeout(7.0, connect=3.5), headers={"User-Agent": _OSINT_UA}
            ) as client:
                r = await client.get(url)
            if r.status_code == 200:
                resp_obj = r.json().get("response") or {}
                docs = resp_obj.get("docs") or []
                total = int(resp_obj.get("numFound") or len(docs))
                if docs and isinstance(docs[0], dict):
                    d0 = docs[0]
                    ident = str(d0.get("identifier") or "")
                    prof = f"https://archive.org/details/{quote(ident)}"
                    return [
                        _n_finding(
                            self,
                            name,
                            inv_id,
                            url,
                            FindingStatus.found,
                            SourceStatus.succeeded,
                            f"Internet Archive: {total:,} work(s) by '{name}'",
                            f"Top item: {d0.get('title', ident)} ({d0.get('mediatype', 'item')})",
                            Confidence.high,
                            {"name": name, "total_works": total, "top_identifier": ident},
                            prof,
                        )
                    ]
                return [
                    _n_finding(
                        self,
                        name,
                        inv_id,
                        url,
                        FindingStatus.not_found,
                        SourceStatus.no_match,
                        f"No Internet Archive works for '{name}'",
                        "0 works found",
                        Confidence.none,
                        {"name": name},
                    )
                ]
        except Exception as exc:
            return [
                _n_finding(
                    self,
                    name,
                    inv_id,
                    url,
                    FindingStatus.unknown,
                    SourceStatus.unavailable,
                    "Internet Archive search unavailable",
                    f"{type(exc).__name__}",
                    Confidence.none,
                    {"name": name},
                )
            ]
        return []


class PeopleWikidataSocialResolverModule(OSINTModule):
    _metadata = ModuleMetadata(
        id="people.wikidata_social_resolver",
        name="Wikidata Official Social Handles & Portrait",
        version="1.0.0",
        supported_targets=[TargetType.name],
        source_name="Wikidata Social IDs",
        source_url="https://www.wikidata.org/",
        description="Resolves verified official social handles (Instagram, Facebook, X/Twitter, Telegram, GitHub) and Wikimedia Commons portrait from Wikidata.",
        category="public_records",
        access_type="public_api",
        enabled=True,
        implementation_status="implemented",
        timeout=7.0,
        max_requests=2,
    )

    @property
    def metadata(self) -> ModuleMetadata:
        return self._metadata

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        inv_id = (context or {}).get("investigation_id", "")
        name = target.strip()
        s_url = f"https://www.wikidata.org/w/api.php?action=wbsearchentities&search={quote(name)}&language=en&format=json&limit=2"
        try:
            await validate_safe_url_async(s_url)
            async with create_safe_client(
                timeout=httpx.Timeout(7.0, connect=3.5), headers={"User-Agent": _OSINT_UA}
            ) as client:
                sr = await client.get(s_url)
                if sr.status_code != 200:
                    return []
                hits = sr.json().get("search") or []
                if not hits:
                    return [
                        _n_finding(
                            self,
                            name,
                            inv_id,
                            s_url,
                            FindingStatus.not_found,
                            SourceStatus.no_match,
                            f"No Wikidata entity for '{name}'",
                            "0 matches",
                            Confidence.none,
                            {"name": name},
                        )
                    ]
                qid = str(hits[0].get("id") or "")
                e_url = f"https://www.wikidata.org/w/api.php?action=wbgetentities&ids={quote(qid)}&props=labels|descriptions|claims&languages=en&format=json"
                await validate_safe_url_async(e_url)
                er = await client.get(e_url)
            if er.status_code == 200:
                ent = ((er.json().get("entities") or {}).get(qid)) or {}
                raw_c = ent.get("claims")
                claims: dict[str, Any] = raw_c if isinstance(raw_c, dict) else {}

                def _val(prop: str) -> str | None:
                    arr = claims.get(prop)
                    if isinstance(arr, list) and arr and isinstance(arr[0], dict):
                        ms = arr[0].get("mainsnak")
                        dv = ms.get("datavalue") if isinstance(ms, dict) else None
                        v = dv.get("value") if isinstance(dv, dict) else None
                        return str(v).strip() if isinstance(v, str) and v.strip() else None
                    return None

                handles = {
                    k: v
                    for k, v in {
                        "instagram": _val("P2003"),
                        "facebook": _val("P2013"),
                        "x_twitter": _val("P2002"),
                        "telegram": _val("P3789"),
                        "github": _val("P2037"),
                    }.items()
                    if v
                }
                p18 = _val("P18")
                portrait = (
                    f"https://commons.wikimedia.org/wiki/Special:FilePath/{quote(p18)}?width=320"
                    if p18
                    else None
                )
                prof = f"https://www.wikidata.org/wiki/{qid}"
                if handles or portrait:
                    return [
                        _n_finding(
                            self,
                            name,
                            inv_id,
                            prof,
                            FindingStatus.found,
                            SourceStatus.succeeded,
                            f"Wikidata Official Handles ({qid}): {len(handles)} linked",
                            ", ".join(f"{k}: @{v}" for k, v in handles.items())
                            or "Wikimedia portrait resolved",
                            Confidence.high,
                            {
                                "name": name,
                                "qid": qid,
                                "social_handles": handles,
                                "avatar_url": portrait,
                            },
                            prof,
                        )
                    ]
                return [
                    _n_finding(
                        self,
                        name,
                        inv_id,
                        prof,
                        FindingStatus.not_found,
                        SourceStatus.no_match,
                        f"Wikidata {qid} has no linked social handles",
                        "Entity found without social handle claims",
                        Confidence.none,
                        {"name": name, "qid": qid},
                        prof,
                    )
                ]
        except Exception as exc:
            return [
                _n_finding(
                    self,
                    name,
                    inv_id,
                    s_url,
                    FindingStatus.unknown,
                    SourceStatus.unavailable,
                    "Wikidata resolver unavailable",
                    f"{type(exc).__name__}",
                    Confidence.none,
                    {"name": name},
                )
            ]
        return []


def get_people_expansion_modules() -> list[OSINTModule]:
    """Return all 8 live-API people/full-name expansion modules."""
    return [
        PeopleGitHubFullnameModule(),
        PeopleStackExchangeUsersModule(),
        PeopleHackerNewsMentionsModule(),
        PeopleTvMazeDirectoryModule(),
        PeopleMusicBrainzArtistModule(),
        PeopleArabicWikipediaModule(),
        PeopleInternetArchiveCreatorModule(),
        PeopleWikidataSocialResolverModule(),
    ]
