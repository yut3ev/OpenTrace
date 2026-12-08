"""Username Expansion Pack: 8 live public-API OSINT modules (Codewars, Scratch, Minecraft/Mojang, Wikimedia, Modrinth, AniList, Speedrun.com, Monkeytype)."""

from __future__ import annotations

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


def _u_finding(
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
        "target_type": TargetType.username.value,
        "search_type": TargetType.username.value,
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


class CodewarsApiUsernameModule(OSINTModule):
    _metadata = ModuleMetadata(
        id="username.codewars_api",
        name="Codewars Public Developer API",
        version="1.0.0",
        supported_targets=[TargetType.username],
        source_name="Codewars",
        source_url="https://www.codewars.com/",
        description="Queries Codewars public API for developer rank, honor, clan, and programming languages.",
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
        u = target.strip().lstrip("@")
        url = f"https://www.codewars.com/api/v1/users/{quote(u)}"
        prof = f"https://www.codewars.com/users/{quote(u)}"
        try:
            await validate_safe_url_async(url)
            async with create_safe_client(
                timeout=httpx.Timeout(6.0, connect=3.0), headers={"User-Agent": _OSINT_UA}
            ) as client:
                r = await client.get(url)
            if r.status_code == 200:
                js = r.json()
                honor = js.get("honor", 0)
                clan = js.get("clan") or ""
                name = js.get("name") or u
                return [
                    _u_finding(
                        self,
                        u,
                        inv_id,
                        url,
                        FindingStatus.found,
                        SourceStatus.succeeded,
                        f"Codewars: {name} (Honor {honor})",
                        f"Clan: {clan or '—'} | Completed kata: {(js.get('codeChallenges') or {}).get('totalCompleted', 0)}",
                        Confidence.high,
                        {"username": u, "display_name": name, "honor": honor, "clan": clan},
                        prof,
                    )
                ]
            if r.status_code == 404:
                return [
                    _u_finding(
                        self,
                        u,
                        inv_id,
                        url,
                        FindingStatus.not_found,
                        SourceStatus.no_match,
                        f"No Codewars account for {u}",
                        "HTTP 404",
                        Confidence.none,
                        {"username": u},
                        prof,
                    )
                ]
        except Exception as exc:
            return [
                _u_finding(
                    self,
                    u,
                    inv_id,
                    url,
                    FindingStatus.unknown,
                    SourceStatus.unavailable,
                    "Codewars API unavailable",
                    f"{type(exc).__name__}",
                    Confidence.none,
                    {"username": u},
                    prof,
                )
            ]
        return []


class ScratchApiUsernameModule(OSINTModule):
    _metadata = ModuleMetadata(
        id="username.scratch_api",
        name="MIT Scratch Public User API",
        version="1.0.0",
        supported_targets=[TargetType.username],
        source_name="MIT Scratch",
        source_url="https://scratch.mit.edu/",
        description="Queries MIT Scratch public API for user ID, country, join date, bio, and avatar.",
        category="community",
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
        u = target.strip().lstrip("@")
        url = f"https://api.scratch.mit.edu/users/{quote(u)}"
        prof = f"https://scratch.mit.edu/users/{quote(u)}/"
        try:
            await validate_safe_url_async(url)
            async with create_safe_client(
                timeout=httpx.Timeout(6.0, connect=3.0), headers={"User-Agent": _OSINT_UA}
            ) as client:
                r = await client.get(url)
            if r.status_code == 200:
                js = r.json()
                raw_p = js.get("profile")
                pr: dict[str, Any] = raw_p if isinstance(raw_p, dict) else {}
                raw_h = js.get("history")
                hi: dict[str, Any] = raw_h if isinstance(raw_h, dict) else {}
                country = str(pr.get("country") or "")
                joined = str(hi.get("joined") or "")
                imgs = pr.get("images") if isinstance(pr.get("images"), dict) else {}
                avatar = imgs.get("90x90") if isinstance(imgs, dict) else None
                return [
                    _u_finding(
                        self,
                        u,
                        inv_id,
                        url,
                        FindingStatus.found,
                        SourceStatus.succeeded,
                        f"Scratch: {js.get('username', u)} ({country or 'Global'})",
                        f"ID: {js.get('id')} | Joined: {joined[:10] or '—'}",
                        Confidence.high,
                        {
                            "username": u,
                            "account_id": js.get("id"),
                            "country": country,
                            "joined": joined,
                            "avatar_url": avatar,
                        },
                        prof,
                    )
                ]
            if r.status_code == 404:
                return [
                    _u_finding(
                        self,
                        u,
                        inv_id,
                        url,
                        FindingStatus.not_found,
                        SourceStatus.no_match,
                        f"No Scratch user for {u}",
                        "HTTP 404",
                        Confidence.none,
                        {"username": u},
                        prof,
                    )
                ]
        except Exception as exc:
            return [
                _u_finding(
                    self,
                    u,
                    inv_id,
                    url,
                    FindingStatus.unknown,
                    SourceStatus.unavailable,
                    "Scratch API unavailable",
                    f"{type(exc).__name__}",
                    Confidence.none,
                    {"username": u},
                    prof,
                )
            ]
        return []


class MinecraftMojangUsernameModule(OSINTModule):
    _metadata = ModuleMetadata(
        id="username.minecraft_mojang",
        name="Minecraft / Mojang Official UUID API",
        version="1.0.0",
        supported_targets=[TargetType.username],
        source_name="Minecraft (Mojang)",
        source_url="https://namemc.com/",
        description="Resolves official Minecraft player UUID and canonical handle via Mojang public API.",
        category="gaming",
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
        u = target.strip().lstrip("@")
        url = f"https://api.mojang.com/users/profiles/minecraft/{quote(u)}"
        prof = f"https://namemc.com/profile/{quote(u)}"
        try:
            await validate_safe_url_async(url)
            async with create_safe_client(
                timeout=httpx.Timeout(6.0, connect=3.0), headers={"User-Agent": _OSINT_UA}
            ) as client:
                r = await client.get(url)
            if r.status_code == 200:
                js = r.json()
                uid = str(js.get("id") or "")
                cname = str(js.get("name") or u)
                if uid:
                    return [
                        _u_finding(
                            self,
                            u,
                            inv_id,
                            url,
                            FindingStatus.found,
                            SourceStatus.succeeded,
                            f"Minecraft Player: {cname}",
                            f"Mojang Permanent UUID: {uid}",
                            Confidence.high,
                            {"username": cname, "account_id": uid},
                            prof,
                        )
                    ]
            if r.status_code in (204, 404):
                return [
                    _u_finding(
                        self,
                        u,
                        inv_id,
                        url,
                        FindingStatus.not_found,
                        SourceStatus.no_match,
                        f"No Minecraft player for {u}",
                        f"HTTP {r.status_code}",
                        Confidence.none,
                        {"username": u},
                        prof,
                    )
                ]
        except Exception as exc:
            return [
                _u_finding(
                    self,
                    u,
                    inv_id,
                    url,
                    FindingStatus.unknown,
                    SourceStatus.unavailable,
                    "Mojang API unavailable",
                    f"{type(exc).__name__}",
                    Confidence.none,
                    {"username": u},
                    prof,
                )
            ]
        return []


class WikimediaUserModule(OSINTModule):
    _metadata = ModuleMetadata(
        id="username.wikimedia_user",
        name="Wikipedia / Wikimedia Contributor API",
        version="1.0.0",
        supported_targets=[TargetType.username],
        source_name="Wikipedia",
        source_url="https://en.wikipedia.org/",
        description="Queries official Wikimedia API for user registration date, edit count, and contributor groups.",
        category="community",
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
        u = target.strip().lstrip("@")
        url = f"https://en.wikipedia.org/w/api.php?action=query&list=users&ususers={quote(u)}&usprop=registration|editcount|groups&format=json"
        prof = f"https://en.wikipedia.org/wiki/User:{quote(u)}"
        try:
            await validate_safe_url_async(url)
            async with create_safe_client(
                timeout=httpx.Timeout(6.0, connect=3.0), headers={"User-Agent": _OSINT_UA}
            ) as client:
                r = await client.get(url)
            if r.status_code == 200:
                users = ((r.json().get("query") or {}).get("users")) or []
                if (
                    users
                    and isinstance(users[0], dict)
                    and "missing" not in users[0]
                    and "invalid" not in users[0]
                ):
                    u0 = users[0]
                    reg = str(u0.get("registration") or "")
                    edits = int(u0.get("editcount") or 0)
                    return [
                        _u_finding(
                            self,
                            u,
                            inv_id,
                            url,
                            FindingStatus.found,
                            SourceStatus.succeeded,
                            f"Wikipedia User: {u0.get('name', u)} ({edits} edits)",
                            f"Registered: {reg[:10] or '—'} | Groups: {', '.join(u0.get('groups') or [])}",
                            Confidence.high,
                            {
                                "username": u0.get("name", u),
                                "account_id": u0.get("userid"),
                                "edit_count": edits,
                                "registration": reg,
                            },
                            prof,
                        )
                    ]
                return [
                    _u_finding(
                        self,
                        u,
                        inv_id,
                        url,
                        FindingStatus.not_found,
                        SourceStatus.no_match,
                        f"No Wikipedia account for {u}",
                        "User not registered on en.wikipedia.org",
                        Confidence.none,
                        {"username": u},
                        prof,
                    )
                ]
        except Exception as exc:
            return [
                _u_finding(
                    self,
                    u,
                    inv_id,
                    url,
                    FindingStatus.unknown,
                    SourceStatus.unavailable,
                    "Wikimedia API unavailable",
                    f"{type(exc).__name__}",
                    Confidence.none,
                    {"username": u},
                    prof,
                )
            ]
        return []


class ModrinthApiUsernameModule(OSINTModule):
    _metadata = ModuleMetadata(
        id="username.modrinth_api",
        name="Modrinth Developer & Creator API",
        version="1.0.0",
        supported_targets=[TargetType.username],
        source_name="Modrinth",
        source_url="https://modrinth.com/",
        description="Queries Modrinth public v2 API for developer account ID, bio, role, avatar, and join date.",
        category="gaming",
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
        u = target.strip().lstrip("@")
        url = f"https://api.modrinth.com/v2/user/{quote(u)}"
        prof = f"https://modrinth.com/user/{quote(u)}"
        try:
            await validate_safe_url_async(url)
            async with create_safe_client(
                timeout=httpx.Timeout(6.0, connect=3.0), headers={"User-Agent": _OSINT_UA}
            ) as client:
                r = await client.get(url)
            if r.status_code == 200:
                row = r.json()
                if isinstance(row, dict) and row.get("id"):
                    uid = str(row.get("id"))
                    uname = str(row.get("username") or u)
                    role = str(row.get("role") or "developer")
                    bio = str(row.get("bio") or "")
                    return [
                        _u_finding(
                            self,
                            u,
                            inv_id,
                            url,
                            FindingStatus.found,
                            SourceStatus.succeeded,
                            f"Modrinth: {uname} ({role})",
                            bio[:160]
                            or f"ID: {uid} | Joined: {str(row.get('created') or '')[:10] or '—'}",
                            Confidence.high,
                            {
                                "username": uname,
                                "account_id": uid,
                                "role": role,
                                "avatar_url": row.get("avatar_url"),
                                "created": row.get("created"),
                            },
                            prof,
                        )
                    ]
            if r.status_code == 404:
                return [
                    _u_finding(
                        self,
                        u,
                        inv_id,
                        url,
                        FindingStatus.not_found,
                        SourceStatus.no_match,
                        f"No Modrinth user for {u}",
                        "HTTP 404",
                        Confidence.none,
                        {"username": u},
                        prof,
                    )
                ]
        except Exception as exc:
            return [
                _u_finding(
                    self,
                    u,
                    inv_id,
                    url,
                    FindingStatus.unknown,
                    SourceStatus.unavailable,
                    "Modrinth API unavailable",
                    f"{type(exc).__name__}",
                    Confidence.none,
                    {"username": u},
                    prof,
                )
            ]
        return []


class AniListApiUsernameModule(OSINTModule):
    _metadata = ModuleMetadata(
        id="username.anilist_api",
        name="AniList Public GraphQL API",
        version="1.0.0",
        supported_targets=[TargetType.username],
        source_name="AniList",
        source_url="https://anilist.co/",
        description="Queries AniList public GraphQL API for user profile, avatar, bio, and anime/manga activity stats.",
        category="community",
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
        u = target.strip().lstrip("@")
        url = "https://graphql.anilist.co"
        prof = f"https://anilist.co/user/{quote(u)}/"
        gql = "query ($n: String) { User(name: $n) { id name siteUrl avatar { large } statistics { anime { count } manga { count } } } }"
        try:
            await validate_safe_url_async(url)
            async with create_safe_client(
                timeout=httpx.Timeout(6.0, connect=3.0), headers={"User-Agent": _OSINT_UA}
            ) as client:
                r = await client.post(url, json={"query": gql, "variables": {"n": u}})
            if r.status_code == 200:
                raw_d = r.json().get("data")
                user = raw_d.get("User") if isinstance(raw_d, dict) else None
                if isinstance(user, dict) and user.get("id"):
                    av = (user.get("avatar") or {}).get("large")
                    st = user.get("statistics") or {}
                    a_cnt = ((st.get("anime") or {}).get("count")) or 0
                    m_cnt = ((st.get("manga") or {}).get("count")) or 0
                    return [
                        _u_finding(
                            self,
                            u,
                            inv_id,
                            url,
                            FindingStatus.found,
                            SourceStatus.succeeded,
                            f"AniList: {user.get('name')} (ID {user.get('id')})",
                            f"Anime entries: {a_cnt} | Manga entries: {m_cnt}",
                            Confidence.high,
                            {
                                "username": user.get("name"),
                                "account_id": user.get("id"),
                                "avatar_url": av,
                                "anime_count": a_cnt,
                                "manga_count": m_cnt,
                            },
                            str(user.get("siteUrl") or prof),
                        )
                    ]
            if r.status_code == 404:
                return [
                    _u_finding(
                        self,
                        u,
                        inv_id,
                        url,
                        FindingStatus.not_found,
                        SourceStatus.no_match,
                        f"No AniList user for {u}",
                        "User not found",
                        Confidence.none,
                        {"username": u},
                        prof,
                    )
                ]
        except Exception as exc:
            return [
                _u_finding(
                    self,
                    u,
                    inv_id,
                    url,
                    FindingStatus.unknown,
                    SourceStatus.unavailable,
                    "AniList API unavailable",
                    f"{type(exc).__name__}",
                    Confidence.none,
                    {"username": u},
                    prof,
                )
            ]
        return []


class SpeedrunApiUsernameModule(OSINTModule):
    _metadata = ModuleMetadata(
        id="username.speedrun_api",
        name="Speedrun.com Public Users API",
        version="1.0.0",
        supported_targets=[TargetType.username],
        source_name="Speedrun.com",
        source_url="https://www.speedrun.com/",
        description="Queries Speedrun.com public v1 API for player profile, country, signup date, and linked Twitch/YouTube/Twitter accounts.",
        category="gaming",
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
        u = target.strip().lstrip("@")
        url = f"https://www.speedrun.com/api/v1/users?lookup={quote(u)}"
        prof = f"https://www.speedrun.com/users/{quote(u)}"
        try:
            await validate_safe_url_async(url)
            async with create_safe_client(
                timeout=httpx.Timeout(6.0, connect=3.0), headers={"User-Agent": _OSINT_UA}
            ) as client:
                r = await client.get(url)
            if r.status_code == 200:
                arr = r.json().get("data") or []
                if arr and isinstance(arr[0], dict):
                    row = arr[0]
                    names = row.get("names") if isinstance(row.get("names"), dict) else {}
                    uname = str(names.get("international") or u) if isinstance(names, dict) else u
                    loc = row.get("location") if isinstance(row.get("location"), dict) else {}
                    country_obj = loc.get("country") if isinstance(loc, dict) else {}
                    country_names = (
                        country_obj.get("names") if isinstance(country_obj, dict) else {}
                    )
                    country = (
                        str(country_names.get("international") or "")
                        if isinstance(country_names, dict)
                        else ""
                    )
                    signup = str(row.get("signup") or "")
                    linked = {
                        k: str((row.get(k) or {}).get("uri") or "")
                        for k in ("twitch", "youtube", "twitter")
                        if isinstance(row.get(k), dict) and (row.get(k) or {}).get("uri")
                    }
                    return [
                        _u_finding(
                            self,
                            u,
                            inv_id,
                            url,
                            FindingStatus.found,
                            SourceStatus.succeeded,
                            f"Speedrun.com: {uname}" + (f" ({country})" if country else ""),
                            f"Signup: {signup[:10] or '—'} | Linked: {', '.join(linked.keys()) or 'none'}",
                            Confidence.high,
                            {
                                "username": uname,
                                "account_id": row.get("id"),
                                "country": country,
                                "signup": signup,
                                "linked_socials": linked,
                            },
                            str(row.get("weblink") or prof),
                        )
                    ]
                return [
                    _u_finding(
                        self,
                        u,
                        inv_id,
                        url,
                        FindingStatus.not_found,
                        SourceStatus.no_match,
                        f"No Speedrun.com user for {u}",
                        "0 matches",
                        Confidence.none,
                        {"username": u},
                        prof,
                    )
                ]
        except Exception as exc:
            return [
                _u_finding(
                    self,
                    u,
                    inv_id,
                    url,
                    FindingStatus.unknown,
                    SourceStatus.unavailable,
                    "Speedrun.com API unavailable",
                    f"{type(exc).__name__}",
                    Confidence.none,
                    {"username": u},
                    prof,
                )
            ]
        return []


class MonkeytypeApiUsernameModule(OSINTModule):
    _metadata = ModuleMetadata(
        id="username.monkeytype_api",
        name="Monkeytype Public Profile API",
        version="1.0.0",
        supported_targets=[TargetType.username],
        source_name="Monkeytype",
        source_url="https://monkeytype.com/",
        description="Queries Monkeytype public profile API for typing stats, join date, bio, and linked social profiles.",
        category="gaming",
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
        u = target.strip().lstrip("@")
        url = f"https://api.monkeytype.com/users/{quote(u)}/profile"
        prof = f"https://monkeytype.com/profile/{quote(u)}"
        try:
            await validate_safe_url_async(url)
            async with create_safe_client(
                timeout=httpx.Timeout(6.0, connect=3.0), headers={"User-Agent": _OSINT_UA}
            ) as client:
                r = await client.get(url)
            if r.status_code == 200:
                row = r.json().get("data")
                if isinstance(row, dict) and row.get("name"):
                    tests = int(row.get("completedTests") or 0)
                    details = row.get("details") if isinstance(row.get("details"), dict) else {}
                    bio = str(details.get("bio") or "") if isinstance(details, dict) else ""
                    return [
                        _u_finding(
                            self,
                            u,
                            inv_id,
                            url,
                            FindingStatus.found,
                            SourceStatus.succeeded,
                            f"Monkeytype: {row.get('name')} ({tests} tests)",
                            bio[:160] or f"Completed typing tests: {tests}",
                            Confidence.high,
                            {"username": row.get("name"), "completed_tests": tests, "bio": bio},
                            prof,
                        )
                    ]
            if r.status_code == 404:
                return [
                    _u_finding(
                        self,
                        u,
                        inv_id,
                        url,
                        FindingStatus.not_found,
                        SourceStatus.no_match,
                        f"No Monkeytype profile for {u}",
                        "HTTP 404",
                        Confidence.none,
                        {"username": u},
                        prof,
                    )
                ]
        except Exception as exc:
            return [
                _u_finding(
                    self,
                    u,
                    inv_id,
                    url,
                    FindingStatus.unknown,
                    SourceStatus.unavailable,
                    "Monkeytype API unavailable",
                    f"{type(exc).__name__}",
                    Confidence.none,
                    {"username": u},
                    prof,
                )
            ]
        return []


def get_username_expansion_modules() -> list[OSINTModule]:
    """Return all 8 live-API username expansion modules."""
    return [
        CodewarsApiUsernameModule(),
        ScratchApiUsernameModule(),
        MinecraftMojangUsernameModule(),
        WikimediaUserModule(),
        ModrinthApiUsernameModule(),
        AniListApiUsernameModule(),
        SpeedrunApiUsernameModule(),
        MonkeytypeApiUsernameModule(),
    ]
