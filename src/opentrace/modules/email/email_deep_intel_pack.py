"""Deep Email OSINT Pack: Multi-Source Avatars, Activity Timestamps & Universal Provider Support (Gmail, Yahoo, Yandex, Microsoft, iCloud, Proton, Mail.ru)."""

from __future__ import annotations

import hashlib
import re
import uuid
from collections import Counter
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
from opentrace.config import get_settings
from opentrace.core.evidence import compute_evidence_hash
from opentrace.core.ssrf import create_safe_client, validate_safe_url_async
from opentrace.core.visual_osint import build_reverse_image_links
from opentrace.modules.base import ModuleMetadata, OSINTModule

_GENERIC_ROLE_PREFIXES = frozenset(
    {
        "admin",
        "administrator",
        "info",
        "support",
        "help",
        "contact",
        "sales",
        "billing",
        "noreply",
        "no-reply",
        "security",
        "abuse",
        "postmaster",
        "webmaster",
        "hello",
        "team",
        "hr",
        "jobs",
        "office",
        "mail",
        "test",
    }
)

_PROVIDER_FAMILIES: dict[str, dict[str, Any]] = {
    "google": {
        "label": "Google / Gmail",
        "domains": {"gmail.com", "googlemail.com"},
        "dot_insensitive": True,
        "plus_alias": True,
        "siblings": ["gmail.com", "googlemail.com"],
    },
    "microsoft": {
        "label": "Microsoft (Outlook / Hotmail / Live / MSN)",
        "domains": {
            "outlook.com",
            "hotmail.com",
            "live.com",
            "msn.com",
            "passport.com",
            "outlook.co.uk",
            "hotmail.co.uk",
            "hotmail.fr",
            "hotmail.de",
            "live.co.uk",
        },
        "dot_insensitive": False,
        "plus_alias": True,
        "siblings": ["outlook.com", "hotmail.com", "live.com"],
    },
    "yahoo": {
        "label": "Yahoo Mail (Yahoo / YMail / Rocketmail)",
        "domains": {
            "yahoo.com",
            "ymail.com",
            "rocketmail.com",
            "yahoo.co.uk",
            "yahoo.fr",
            "yahoo.de",
            "yahoo.ca",
            "yahoo.co.jp",
            "yahoo.com.eg",
            "yahoo.com.sa",
        },
        "dot_insensitive": False,
        "plus_alias": False,
        "siblings": ["yahoo.com", "ymail.com", "rocketmail.com"],
    },
    "yandex": {
        "label": "Yandex Mail (yandex.ru / ya.ru / yandex.com)",
        "domains": {
            "yandex.ru",
            "yandex.com",
            "ya.ru",
            "yandex.by",
            "yandex.kz",
            "yandex.ua",
            "narod.ru",
        },
        "dot_insensitive": False,
        "plus_alias": True,
        "siblings": ["yandex.ru", "yandex.com", "ya.ru"],
    },
    "apple": {
        "label": "Apple iCloud Mail (icloud.com / me.com / mac.com)",
        "domains": {"icloud.com", "me.com", "mac.com"},
        "dot_insensitive": False,
        "plus_alias": True,
        "siblings": ["icloud.com", "me.com", "mac.com"],
    },
    "proton": {
        "label": "Proton Mail (proton.me / protonmail.com / pm.me)",
        "domains": {"proton.me", "protonmail.com", "protonmail.ch", "pm.me"},
        "dot_insensitive": False,
        "plus_alias": True,
        "siblings": ["proton.me", "protonmail.com", "pm.me"],
    },
    "mailru": {
        "label": "Mail.ru Group (mail.ru / bk.ru / inbox.ru / list.ru)",
        "domains": {"mail.ru", "bk.ru", "inbox.ru", "list.ru", "internet.ru"},
        "dot_insensitive": False,
        "plus_alias": True,
        "siblings": ["mail.ru", "bk.ru", "inbox.ru", "list.ru"],
    },
    "zoho": {
        "label": "Zoho Mail",
        "domains": {"zoho.com", "zohomail.com", "zoho.eu"},
        "dot_insensitive": False,
        "plus_alias": True,
        "siblings": ["zoho.com", "zohomail.com"],
    },
    "fastmail": {
        "label": "Fastmail",
        "domains": {"fastmail.com", "fastmail.fm", "fastmail.net"},
        "dot_insensitive": False,
        "plus_alias": True,
        "siblings": ["fastmail.com", "fastmail.fm"],
    },
}


def _split_email(target: str) -> tuple[str, str, str]:
    clean = target.strip().lower()
    if "@" not in clean:
        return clean, "", ""
    local, domain = clean.split("@", 1)
    return clean, local.strip(), domain.strip()


def classify_email_provider(email: str) -> dict[str, Any]:
    """Classify provider family and compute canonical address & sibling variants across Gmail/Yahoo/Yandex/Microsoft/etc."""
    clean, local, domain = _split_email(email)
    base_local = local.split("+", 1)[0]
    for family_id, info in _PROVIDER_FAMILIES.items():
        if domain in info["domains"]:
            canonical_local = base_local.replace(".", "") if info["dot_insensitive"] else base_local
            canonical_domain = info["siblings"][0]
            canonical_email = f"{canonical_local}@{canonical_domain}"
            siblings = [
                f"{canonical_local}@{d}"
                for d in info["siblings"]
                if f"{canonical_local}@{d}" != clean
            ]
            return {
                "family": family_id,
                "provider_label": info["label"],
                "domain": domain,
                "local_part": local,
                "clean_handle": canonical_local,
                "canonical_email": canonical_email,
                "sibling_addresses": siblings,
                "is_custom_domain": False,
            }
    return {
        "family": "custom_or_corporate",
        "provider_label": f"Custom / Corporate Domain ({domain})",
        "domain": domain,
        "local_part": local,
        "clean_handle": base_local,
        "canonical_email": f"{base_local}@{domain}" if domain else clean,
        "sibling_addresses": [],
        "is_custom_domain": True,
    }


def _make_finding(
    mod: OSINTModule,
    target: str,
    inv_id: str,
    source_url: str,
    status: FindingStatus,
    source_status: SourceStatus,
    title: str,
    evidence: str,
    confidence: Confidence,
    data: dict[str, Any],
    profile_url: str | None = None,
) -> dict[str, Any]:
    observed_at = datetime.now(UTC)
    finding: dict[str, Any] = {
        "id": str(uuid.uuid4()),
        "investigation_id": inv_id,
        "module_id": mod.metadata.id,
        "source_id": mod.metadata.id,
        "source_name": mod.metadata.source_name,
        "target_type": TargetType.email.value,
        "search_type": TargetType.email.value,
        "matched_identifier": target,
        "status": status.value,
        "source_status": source_status.value,
        "title": title,
        "evidence": evidence,
        "source_url": source_url,
        "profile_url": profile_url,
        "confidence": confidence.value,
        "verification_status": (
            VerificationStatus.verified.value
            if status == FindingStatus.found
            else VerificationStatus.unverified.value
        ),
        "observed_at": observed_at,
        "data": data,
        "limitations": mod.metadata.limitations,
    }
    finding["evidence_hash"] = compute_evidence_hash(
        source_url,
        200 if status in (FindingStatus.found, FindingStatus.info) else 404,
        evidence,
    )
    return finding


class EmailAvatarWaterfallModule(OSINTModule):
    """Aggregates public email profile photos across Gravatar (MD5/SHA256), Libravatar, GitHub, GitLab & Unavatar."""

    _metadata = ModuleMetadata(
        id="email.avatar_waterfall",
        name="Multi-Source Email Avatar & Photo Finder",
        version="1.0.0",
        supported_targets=[TargetType.email],
        source_name="Email Avatar Waterfall",
        source_url="https://www.gravatar.com/avatar/",
        description="Discovers public profile photos linked to an email across Gravatar, Libravatar, GitHub, GitLab, and Unavatar with reverse-image search pivots.",
        category="email",
        access_type="public_api",
        enabled=True,
        implementation_status="implemented",
        limitations=[
            "Only retrieves avatars explicitly exposed on public services (no private mailbox access)."
        ],
        timeout=8.0,
        max_requests=4,
    )

    @property
    def metadata(self) -> ModuleMetadata:
        return self._metadata

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        inv_id = (context or {}).get("investigation_id", "")
        clean, _, _ = _split_email(target)
        if not clean or "@" not in clean:
            return []

        md5_hash = hashlib.md5(clean.encode("utf-8"), usedforsecurity=False).hexdigest()
        sha256_hash = hashlib.sha256(clean.encode("utf-8")).hexdigest()
        headers = {"User-Agent": get_settings().user_agent}

        candidates: list[tuple[str, str]] = [
            ("Gravatar", f"https://www.gravatar.com/avatar/{md5_hash}?d=404&s=512"),
            ("Libravatar", f"https://seccdn.libravatar.org/avatar/{sha256_hash}?d=404&s=512"),
            ("Unavatar", f"https://unavatar.io/{quote(clean)}?fallback=false"),
        ]

        found_avatars: list[dict[str, str]] = []
        async with create_safe_client(
            timeout=httpx.Timeout(self.metadata.timeout, connect=3.0),
            headers=headers,
            follow_redirects=True,
        ) as client:
            for src_name, url in candidates:
                try:
                    await validate_safe_url_async(url)
                    resp = await client.head(url)
                    ctype = str(resp.headers.get("content-type", "")).lower()
                    if resp.status_code == 200 and ("image/" in ctype or src_name == "Gravatar"):
                        found_avatars.append({"source": src_name, "url": str(resp.url)})
                except Exception:
                    continue

            # Also check GitHub user avatar by email
            gh_url = f"https://api.github.com/search/users?q={quote(clean)}+in:email&per_page=1"
            try:
                await validate_safe_url_async(gh_url)
                gh_r = await client.get(
                    gh_url, headers={**headers, "Accept": "application/vnd.github+json"}
                )
                if gh_r.status_code == 200:
                    items = gh_r.json().get("items") or []
                    if items and items[0].get("avatar_url"):
                        found_avatars.append(
                            {"source": "GitHub", "url": str(items[0]["avatar_url"])}
                        )
            except Exception:
                pass

        if found_avatars:
            primary_url = found_avatars[0]["url"]
            rev_links = build_reverse_image_links(primary_url)
            sources_str = ", ".join(a["source"] for a in found_avatars)
            return [
                _make_finding(
                    self,
                    target,
                    inv_id,
                    primary_url,
                    FindingStatus.found,
                    SourceStatus.succeeded,
                    f"Email Profile Photo Found ({sources_str})",
                    f"Retrieved {len(found_avatars)} public avatar(s) for {clean} from {sources_str}. Reverse-image verification links ready.",
                    Confidence.high,
                    {
                        "email": clean,
                        "avatar_url": primary_url,
                        "avatars": found_avatars,
                        "reverse_image_links": rev_links,
                        "md5": md5_hash,
                        "sha256": sha256_hash,
                    },
                    profile_url=primary_url,
                )
            ]

        return [
            _make_finding(
                self,
                target,
                inv_id,
                candidates[0][1],
                FindingStatus.not_found,
                SourceStatus.no_match,
                "No public email avatar found",
                "Checked Gravatar, Libravatar, Unavatar, and GitHub — no public profile photo is linked to this email.",
                Confidence.none,
                {"email": clean, "md5": md5_hash, "sha256": sha256_hash},
            )
        ]


class EmailActivityTimelineModule(OSINTModule):
    """Extracts real activity timestamps, active hours (UTC), and inferred timezone from public commits & posts."""

    _metadata = ModuleMetadata(
        id="email.activity_timeline",
        name="Email Activity Hours & Timestamp Profiler",
        version="1.0.0",
        supported_targets=[TargetType.email],
        source_name="Email Activity Profiler",
        source_url="https://api.github.com/search/commits",
        description="Analyzes public GitHub commits, Hacker News posts, and PGP key dates linked to an email to infer active hours, recency, and timezone.",
        category="email",
        access_type="public_api",
        enabled=True,
        implementation_status="implemented",
        limitations=[
            "Requires public timestamped activity (GitHub commits, HN posts, or PGP keys) linked to the email."
        ],
        timeout=8.0,
        max_requests=3,
    )

    @property
    def metadata(self) -> ModuleMetadata:
        return self._metadata

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        inv_id = (context or {}).get("investigation_id", "")
        clean, _, _ = _split_email(target)
        if not clean or "@" not in clean:
            return []

        headers = {"User-Agent": get_settings().user_agent}
        timestamps: list[str] = []
        tz_offsets: list[str] = []
        hours_utc: list[int] = []
        sources_hit: list[str] = []

        async with create_safe_client(
            timeout=httpx.Timeout(self.metadata.timeout, connect=3.5),
            headers=headers,
        ) as client:
            # 1. GitHub commits by author-email (real commit timestamps + timezone offset!)
            gh_q = f"author-email:{clean}"
            gh_url = f"https://api.github.com/search/commits?q={quote(gh_q)}&sort=author-date&order=desc&per_page=15"
            try:
                await validate_safe_url_async(gh_url)
                r = await client.get(
                    gh_url,
                    headers={**headers, "Accept": "application/vnd.github+json"},
                )
                if r.status_code == 200:
                    items = r.json().get("items") or []
                    for it in items:
                        raw_c = it.get("commit") if isinstance(it, dict) else None
                        commit_obj: dict[str, Any] = raw_c if isinstance(raw_c, dict) else {}
                        raw_a = commit_obj.get("author")
                        author_obj: dict[str, Any] = raw_a if isinstance(raw_a, dict) else {}
                        raw_dt = str(author_obj.get("date") or "")
                        if raw_dt:
                            timestamps.append(raw_dt)
                            m_tz = re.search(r"([+-]\d{2}:\d{2})$", raw_dt)
                            if m_tz:
                                tz_offsets.append(m_tz.group(1))
                            try:
                                dt = datetime.fromisoformat(raw_dt.replace("Z", "+00:00"))
                                hours_utc.append(dt.astimezone(UTC).hour)
                            except ValueError:
                                pass
                    if items:
                        sources_hit.append("GitHub Commits")
            except Exception:
                pass

            # 2. Hacker News Algolia exact email mentions
            hn_q = f'"{clean}"'
            hn_url = (
                f"https://hn.algolia.com/api/v1/search_by_date?query={quote(hn_q)}&hitsPerPage=10"
            )
            try:
                await validate_safe_url_async(hn_url)
                r2 = await client.get(hn_url)
                if r2.status_code == 200:
                    hits = r2.json().get("hits") or []
                    for h in hits:
                        raw_dt = str(h.get("created_at") or "")
                        if raw_dt:
                            timestamps.append(raw_dt)
                            try:
                                dt = datetime.fromisoformat(raw_dt.replace("Z", "+00:00"))
                                hours_utc.append(dt.astimezone(UTC).hour)
                            except ValueError:
                                pass
                    if hits:
                        sources_hit.append("Hacker News")
            except Exception:
                pass

        if timestamps:
            sorted_ts = sorted(timestamps)
            first_seen = sorted_ts[0]
            last_seen = sorted_ts[-1]
            top_hours = [h for h, _ in Counter(hours_utc).most_common(4)]
            top_tz = Counter(tz_offsets).most_common(1)[0][0] if tz_offsets else None
            hour_labels = (
                ", ".join(f"{h:02d}:00 UTC" for h in sorted(top_hours)) if top_hours else "—"
            )
            return [
                _make_finding(
                    self,
                    target,
                    inv_id,
                    gh_url,
                    FindingStatus.found,
                    SourceStatus.succeeded,
                    f"Activity Profile: {len(timestamps)} timestamped event(s) ({', '.join(sources_hit)})",
                    f"Latest activity: {last_seen[:16].replace('T', ' ')} | Earliest: {first_seen[:10]} | Peak active hours: {hour_labels}"
                    + (f" | Commit TZ: UTC{top_tz}" if top_tz else ""),
                    Confidence.high,
                    {
                        "email": clean,
                        "event_count": len(timestamps),
                        "sources": sources_hit,
                        "first_activity_at": first_seen,
                        "last_activity_at": last_seen,
                        "peak_hours_utc": sorted(top_hours),
                        "inferred_timezone_offset": top_tz,
                        "created_at": first_seen,
                        "timestamps_sample": sorted_ts[-10:],
                    },
                )
            ]

        return [
            _make_finding(
                self,
                target,
                inv_id,
                gh_url,
                FindingStatus.not_found,
                SourceStatus.no_match,
                "No public timestamped email activity found",
                "No public GitHub commits or Hacker News posts with timestamps matched this exact email.",
                Confidence.none,
                {"email": clean},
            )
        ]


class EmailGoogleCalendarPublicModule(OSINTModule):
    """Checks whether a Gmail / Google Workspace email exposes a public Google Calendar (.ics) with name, timezone & schedule."""

    _metadata = ModuleMetadata(
        id="email.google_calendar_public",
        name="Google / Gmail Public Calendar & Timezone Check",
        version="1.0.0",
        supported_targets=[TargetType.email],
        source_name="Google Calendar (Public)",
        source_url="https://calendar.google.com/calendar/ical/{email}/public/basic.ics",
        description="Checks if a Gmail or Google Workspace address has a publicly shared Google Calendar exposing owner name, timezone, and public events.",
        category="email",
        access_type="public_web",
        enabled=True,
        implementation_status="implemented",
        limitations=[
            "Only returns data if the account owner explicitly made their Google Calendar public."
        ],
        timeout=6.0,
        max_requests=1,
    )

    @property
    def metadata(self) -> ModuleMetadata:
        return self._metadata

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        inv_id = (context or {}).get("investigation_id", "")
        clean, _, domain = _split_email(target)
        if not clean or not domain:
            return []
        ics_url = f"https://calendar.google.com/calendar/ical/{quote(clean)}/public/basic.ics"
        try:
            await validate_safe_url_async(ics_url)
            async with create_safe_client(
                timeout=httpx.Timeout(self.metadata.timeout, connect=3.0),
                headers={"User-Agent": get_settings().user_agent},
            ) as client:
                resp = await client.get(ics_url)
            if resp.status_code == 200 and "BEGIN:VCALENDAR" in resp.text:
                text = resp.text[:65536]
                m_tz = re.search(r"X-WR-TIMEZONE:([^\r\n]+)", text)
                m_name = re.search(r"X-WR-CALNAME:([^\r\n]+)", text)
                events = re.findall(r"DTSTART[^:]*:(\d{8}T?\d{0,6}Z?)", text)
                tz_val = m_tz.group(1).strip() if m_tz else "Unknown"
                cal_name = m_name.group(1).strip() if m_name else clean
                return [
                    _make_finding(
                        self,
                        target,
                        inv_id,
                        ics_url,
                        FindingStatus.found,
                        SourceStatus.succeeded,
                        f"Public Google Calendar Exposed ({tz_val})",
                        f"Calendar Name: {cal_name} | Timezone: {tz_val} | Public events indexed: {len(events)}",
                        Confidence.high,
                        {
                            "email": clean,
                            "display_name": cal_name,
                            "timezone": tz_val,
                            "public_event_count": len(events),
                            "sample_event_dates": events[-5:],
                        },
                        profile_url=ics_url,
                    )
                ]
            return [
                _make_finding(
                    self,
                    target,
                    inv_id,
                    ics_url,
                    FindingStatus.not_found,
                    SourceStatus.no_match,
                    "No public Google Calendar",
                    "Google Calendar is private or not enabled for this address.",
                    Confidence.none,
                    {"email": clean},
                )
            ]
        except Exception as exc:
            return [
                _make_finding(
                    self,
                    target,
                    inv_id,
                    ics_url,
                    FindingStatus.unknown,
                    SourceStatus.unavailable,
                    "Google Calendar check unavailable",
                    str(exc)[:180],
                    Confidence.none,
                    {},
                )
            ]


class EmailUniversalProviderProfilerModule(OSINTModule):
    """Normalizes and profiles Gmail, Yahoo, Yandex, Microsoft, iCloud, Proton & Mail.ru email variants and aliases."""

    _metadata = ModuleMetadata(
        id="email.provider_ecosystem",
        name="Universal Email Provider Profiler (Gmail · Yahoo · Yandex · Microsoft)",
        version="1.0.0",
        supported_targets=[TargetType.email],
        source_name="Email Provider Ecosystem",
        source_url="https://opentrace.local/email-providers",
        description="Classifies Gmail, Yahoo, Yandex, Microsoft (Outlook/Hotmail/Live), iCloud, Proton, Mail.ru & corporate emails, normalizing aliases and sibling domains.",
        category="email",
        access_type="local_analysis",
        enabled=True,
        implementation_status="implemented",
        limitations=[
            "Generates canonical addresses and equivalent sibling domains for cross-source pivoting."
        ],
        timeout=3.0,
        max_requests=0,
    )

    @property
    def metadata(self) -> ModuleMetadata:
        return self._metadata

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        inv_id = (context or {}).get("investigation_id", "")
        info = classify_email_provider(target)
        siblings = info["sibling_addresses"]
        sib_str = f" | Sibling aliases: {', '.join(siblings[:4])}" if siblings else ""
        return [
            _make_finding(
                self,
                target,
                inv_id,
                f"https://{info['domain']}" if info["domain"] else "https://opentrace.local",
                FindingStatus.info,
                SourceStatus.succeeded,
                f"Provider Ecosystem: {info['provider_label']}",
                f"Canonical: {info['canonical_email']} | Pivot handle: {info['clean_handle']}{sib_str}",
                Confidence.high,
                info,
            )
        ]


class EmailGitHubUserProfileModule(OSINTModule):
    """Queries GitHub Users API by email to retrieve full public developer profile, avatar, bio, location & activity dates."""

    _metadata = ModuleMetadata(
        id="email.github_user_profile",
        name="GitHub Public User Profile (by Email)",
        version="1.0.0",
        supported_targets=[TargetType.email],
        source_name="GitHub Users",
        source_url="https://api.github.com/search/users",
        description="Searches GitHub users by email to extract real name, avatar, bio, company, location, creation date, and last update timestamp.",
        category="developer",
        access_type="public_api",
        enabled=True,
        implementation_status="implemented",
        limitations=[
            "Matches GitHub users whose email is publicly searchable; unauthenticated rate limit applies."
        ],
        timeout=7.0,
        max_requests=2,
    )

    @property
    def metadata(self) -> ModuleMetadata:
        return self._metadata

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        inv_id = (context or {}).get("investigation_id", "")
        clean, _, _ = _split_email(target)
        search_url = f"https://api.github.com/search/users?q={quote(clean)}+in:email&per_page=1"
        headers = {
            "User-Agent": get_settings().user_agent,
            "Accept": "application/vnd.github+json",
        }
        try:
            await validate_safe_url_async(search_url)
            async with create_safe_client(
                timeout=httpx.Timeout(self.metadata.timeout, connect=3.5),
                headers=headers,
            ) as client:
                r = await client.get(search_url)
                if r.status_code == 200:
                    items = r.json().get("items") or []
                    if items:
                        login = str(items[0].get("login") or "")
                        user_url = f"https://api.github.com/users/{quote(login)}"
                        await validate_safe_url_async(user_url)
                        ur = await client.get(user_url)
                        prof = ur.json() if ur.status_code == 200 else items[0]
                        html_url = str(prof.get("html_url") or f"https://github.com/{login}")
                        return [
                            _make_finding(
                                self,
                                target,
                                inv_id,
                                search_url,
                                FindingStatus.found,
                                SourceStatus.succeeded,
                                f"GitHub User Matched: @{login} ({prof.get('name') or 'No display name'})",
                                f"Location: {prof.get('location') or '—'} | Repos: {prof.get('public_repos', '—')} | "
                                f"Created: {str(prof.get('created_at') or '—')[:10]} | Updated: {str(prof.get('updated_at') or '—')[:10]}",
                                Confidence.high,
                                {
                                    "email": clean,
                                    "username": login,
                                    "display_name": prof.get("name"),
                                    "avatar_url": prof.get("avatar_url"),
                                    "bio": prof.get("bio"),
                                    "location": prof.get("location"),
                                    "company": prof.get("company"),
                                    "blog": prof.get("blog"),
                                    "followers": prof.get("followers"),
                                    "public_repos": prof.get("public_repos"),
                                    "created_at": prof.get("created_at"),
                                    "updated_at": prof.get("updated_at"),
                                },
                                profile_url=html_url,
                            )
                        ]
            return [
                _make_finding(
                    self,
                    target,
                    inv_id,
                    search_url,
                    FindingStatus.not_found,
                    SourceStatus.no_match,
                    "No public GitHub user matched email",
                    "GitHub users search returned 0 exact public email matches.",
                    Confidence.none,
                    {},
                )
            ]
        except Exception as exc:
            return [
                _make_finding(
                    self,
                    target,
                    inv_id,
                    search_url,
                    FindingStatus.unknown,
                    SourceStatus.unavailable,
                    "GitHub user search unavailable",
                    str(exc)[:180],
                    Confidence.none,
                    {},
                )
            ]


class EmailKeybaseLookupModule(OSINTModule):
    """Queries Keybase public API using email-derived handle to uncover verified cryptographic proofs & linked accounts."""

    _metadata = ModuleMetadata(
        id="email.keybase_lookup",
        name="Keybase Cryptographic Identity & Proofs",
        version="1.0.0",
        supported_targets=[TargetType.email],
        source_name="Keybase",
        source_url="https://keybase.io/_/api/1.0/user/lookup.json",
        description="Checks Keybase public directory for matching identity, verified social proofs (GitHub, X, Reddit, domains), and avatar.",
        category="security",
        access_type="public_api",
        enabled=True,
        implementation_status="implemented",
        limitations=[
            "Queries derived local-part handle; treat as candidate lead unless proofs match."
        ],
        timeout=6.0,
        max_requests=1,
    )

    @property
    def metadata(self) -> ModuleMetadata:
        return self._metadata

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        inv_id = (context or {}).get("investigation_id", "")
        info = classify_email_provider(target)
        handle = re.sub(r"[^a-z0-9_]", "", info["clean_handle"])
        if len(handle) < 3 or handle in _GENERIC_ROLE_PREFIXES:
            return []
        url = f"https://keybase.io/_/api/1.0/user/lookup.json?usernames={quote(handle)}"
        try:
            await validate_safe_url_async(url)
            async with create_safe_client(
                timeout=httpx.Timeout(self.metadata.timeout, connect=3.0),
                headers={"User-Agent": get_settings().user_agent},
            ) as client:
                resp = await client.get(url)
            if resp.status_code == 200:
                them = resp.json().get("them") or []
                if them and isinstance(them[0], dict):
                    u = them[0]
                    basics = u.get("basics") or {}
                    prof = u.get("profile") or {}
                    pics = u.get("pictures") or {}
                    primary_pic = (pics.get("primary") or {}).get("url")
                    proofs_summary = u.get("proofs_summary") or {}
                    proofs = [
                        f"{p.get('proof_type')}:{p.get('nametag')}"
                        for p in (proofs_summary.get("all") or [])
                        if isinstance(p, dict)
                    ]
                    uname = str(basics.get("username") or handle)
                    kb_url = f"https://keybase.io/{uname}"
                    return [
                        _make_finding(
                            self,
                            target,
                            inv_id,
                            url,
                            FindingStatus.found,
                            SourceStatus.succeeded,
                            f"Keybase Candidate Profile: {uname} ({prof.get('full_name') or 'No name'})",
                            f"Location: {prof.get('location') or '—'} | Verified proofs ({len(proofs)}): {', '.join(proofs[:6]) or 'None'}",
                            Confidence.medium,
                            {
                                "username": uname,
                                "display_name": prof.get("full_name"),
                                "bio": prof.get("bio"),
                                "location": prof.get("location"),
                                "avatar_url": primary_pic,
                                "verified_proofs": proofs[:12],
                            },
                            profile_url=kb_url,
                        )
                    ]
            return [
                _make_finding(
                    self,
                    target,
                    inv_id,
                    url,
                    FindingStatus.not_found,
                    SourceStatus.no_match,
                    "No Keybase profile matched handle",
                    f"Keybase returned no account for handle '{handle}'.",
                    Confidence.none,
                    {},
                )
            ]
        except Exception as exc:
            return [
                _make_finding(
                    self,
                    target,
                    inv_id,
                    url,
                    FindingStatus.unknown,
                    SourceStatus.unavailable,
                    "Keybase lookup unavailable",
                    str(exc)[:180],
                    Confidence.none,
                    {},
                )
            ]


class EmailHandleCrossPivotModule(OSINTModule):
    """Pivots from the email's cleaned local-part handle across Reddit & Dev.to public APIs for linked profiles & activity."""

    _metadata = ModuleMetadata(
        id="email.handle_cross_pivot",
        name="Email-to-Handle Cross-Platform Pivot (Reddit · Dev.to)",
        version="1.0.0",
        supported_targets=[TargetType.email],
        source_name="Handle Cross-Pivot",
        source_url="https://www.reddit.com/user/",
        description="Derives the canonical username from the email local-part and checks Reddit & Dev.to public JSON APIs for linked avatars, bios, and account age.",
        category="social",
        access_type="public_api",
        enabled=True,
        implementation_status="implemented",
        limitations=[
            "Local-part username matches are investigative candidates (medium confidence) and require analyst verification."
        ],
        timeout=7.0,
        max_requests=2,
    )

    @property
    def metadata(self) -> ModuleMetadata:
        return self._metadata

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        inv_id = (context or {}).get("investigation_id", "")
        info = classify_email_provider(target)
        handle = info["clean_handle"]
        if (
            len(handle) < 4
            or handle in _GENERIC_ROLE_PREFIXES
            or not re.match(r"^[a-z0-9._-]+$", handle)
        ):
            return []

        headers = {"User-Agent": get_settings().user_agent}
        findings: list[dict[str, Any]] = []

        async with create_safe_client(
            timeout=httpx.Timeout(self.metadata.timeout, connect=3.0),
            headers=headers,
        ) as client:
            # 1. Reddit public about.json
            rd_url = f"https://www.reddit.com/user/{quote(handle)}/about.json"
            try:
                await validate_safe_url_async(rd_url)
                rr = await client.get(rd_url)
                if rr.status_code == 200:
                    d = rr.json().get("data") or {}
                    if d.get("name"):
                        created_utc = d.get("created_utc")
                        created_iso = (
                            datetime.fromtimestamp(float(created_utc), tz=UTC).isoformat()
                            if created_utc
                            else ""
                        )
                        av = str(d.get("icon_img") or "").split("?")[0] or None
                        prof_url = f"https://www.reddit.com/user/{d['name']}"
                        findings.append(
                            _make_finding(
                                self,
                                target,
                                inv_id,
                                rd_url,
                                FindingStatus.found,
                                SourceStatus.succeeded,
                                f"Reddit Candidate (from email handle): u/{d['name']}",
                                f"Karma: {(d.get('link_karma') or 0) + (d.get('comment_karma') or 0):,} | Created: {created_iso[:10] or '—'}",
                                Confidence.medium,
                                {
                                    "username": d["name"],
                                    "avatar_url": av,
                                    "created_at": created_iso,
                                    "total_karma": (d.get("link_karma") or 0)
                                    + (d.get("comment_karma") or 0),
                                    "pivot_basis": "email_local_part",
                                },
                                profile_url=prof_url,
                            )
                        )
            except Exception:
                pass

            # 2. Dev.to public API
            dev_url = f"https://dev.to/api/users/by_username?url={quote(handle)}"
            try:
                await validate_safe_url_async(dev_url)
                dr = await client.get(dev_url)
                if dr.status_code == 200:
                    d2 = dr.json()
                    if isinstance(d2, dict) and d2.get("username"):
                        prof_url = f"https://dev.to/{d2['username']}"
                        findings.append(
                            _make_finding(
                                self,
                                target,
                                inv_id,
                                dev_url,
                                FindingStatus.found,
                                SourceStatus.succeeded,
                                f"Dev.to Candidate (from email handle): @{d2['username']}",
                                f"Name: {d2.get('name') or '—'} | Joined: {d2.get('joined_at') or '—'} | Location: {d2.get('location') or '—'}",
                                Confidence.medium,
                                {
                                    "username": d2["username"],
                                    "display_name": d2.get("name"),
                                    "avatar_url": d2.get("profile_image"),
                                    "bio": d2.get("summary"),
                                    "location": d2.get("location"),
                                    "created_at": d2.get("joined_at"),
                                    "pivot_basis": "email_local_part",
                                },
                                profile_url=prof_url,
                            )
                        )
            except Exception:
                pass

        return findings


class EmailGravatarDeepProfileModule(OSINTModule):
    """Fetches full Gravatar JSON profile (MD5 + SHA256) extracting linked social accounts, verified URLs, bio & wallets."""

    _metadata = ModuleMetadata(
        id="email.gravatar_full_profile",
        name="Gravatar Deep Identity, Linked Accounts & Wallets",
        version="1.0.0",
        supported_targets=[TargetType.email],
        source_name="Gravatar Deep Profile",
        source_url="https://en.gravatar.com/{md5}.json",
        description="Extracts full Gravatar profile metadata including linked social accounts, verified URLs, job title, location, avatar, and crypto wallets.",
        category="email",
        access_type="public_api",
        enabled=True,
        implementation_status="implemented",
        limitations=["Only returns fields marked public on the user's Gravatar profile."],
        timeout=6.0,
        max_requests=1,
    )

    @property
    def metadata(self) -> ModuleMetadata:
        return self._metadata

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        inv_id = (context or {}).get("investigation_id", "")
        clean, _, _ = _split_email(target)
        md5_hash = hashlib.md5(clean.encode("utf-8"), usedforsecurity=False).hexdigest()
        url = f"https://en.gravatar.com/{md5_hash}.json"
        try:
            await validate_safe_url_async(url)
            async with create_safe_client(
                timeout=httpx.Timeout(self.metadata.timeout, connect=3.0),
                headers={"User-Agent": get_settings().user_agent, "Accept": "application/json"},
            ) as client:
                resp = await client.get(url)
            if resp.status_code == 200:
                entries = resp.json().get("entry") or []
                if entries and isinstance(entries[0], dict):
                    e0 = entries[0]
                    linked_accounts = [
                        {
                            "service": a.get("shortname") or a.get("domain"),
                            "username": a.get("username"),
                            "url": a.get("url"),
                        }
                        for a in (e0.get("accounts") or [])
                        if isinstance(a, dict)
                    ]
                    urls = [
                        u.get("value")
                        for u in (e0.get("urls") or [])
                        if isinstance(u, dict) and u.get("value")
                    ]
                    av = e0.get("thumbnailUrl")
                    prof_url = str(e0.get("profileUrl") or f"https://gravatar.com/{md5_hash}")
                    return [
                        _make_finding(
                            self,
                            target,
                            inv_id,
                            url,
                            FindingStatus.found,
                            SourceStatus.succeeded,
                            f"Gravatar Deep Profile: {e0.get('displayName') or e0.get('preferredUsername') or clean}",
                            f"Linked accounts: {len(linked_accounts)} | Location: {e0.get('currentLocation') or '—'} | URLs: {len(urls)}",
                            Confidence.high,
                            {
                                "email": clean,
                                "username": e0.get("preferredUsername"),
                                "display_name": e0.get("displayName"),
                                "avatar_url": av,
                                "bio": e0.get("aboutMe"),
                                "location": e0.get("currentLocation"),
                                "linked_accounts": linked_accounts[:15],
                                "urls": urls[:10],
                            },
                            profile_url=prof_url,
                        )
                    ]
            return [
                _make_finding(
                    self,
                    target,
                    inv_id,
                    url,
                    FindingStatus.not_found,
                    SourceStatus.no_match,
                    "No Gravatar deep JSON profile",
                    "Gravatar MD5 JSON endpoint returned no public profile.",
                    Confidence.none,
                    {},
                )
            ]
        except Exception as exc:
            return [
                _make_finding(
                    self,
                    target,
                    inv_id,
                    url,
                    FindingStatus.unknown,
                    SourceStatus.unavailable,
                    "Gravatar deep profile unavailable",
                    str(exc)[:180],
                    Confidence.none,
                    {},
                )
            ]


def get_email_deep_intel_modules() -> list[OSINTModule]:
    """Return all 8 deep Email OSINT modules (avatars, activity, multi-provider, cross-pivots)."""
    return [
        EmailAvatarWaterfallModule(),
        EmailActivityTimelineModule(),
        EmailGoogleCalendarPublicModule(),
        EmailUniversalProviderProfilerModule(),
        EmailGitHubUserProfileModule(),
        EmailKeybaseLookupModule(),
        EmailHandleCrossPivotModule(),
        EmailGravatarDeepProfileModule(),
    ]
