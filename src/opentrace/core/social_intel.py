"""Social Profile Deep Intel & Authenticity Analyzer for Facebook, Instagram, and Telegram.

Supports multi-input queries (username, profile URL, email, phone number, or full name)
and enriches results using lawful public sources: direct public metadata, DuckDuckGo
public search index, Wayback Machine CDX archives, Wikidata official social IDs,
Gravatar/GitHub/Unavatar public avatars, and MENA/global phone & email intel.
"""

from __future__ import annotations

import asyncio
import hashlib
import html
import re
from datetime import UTC, datetime
from typing import Any
from urllib.parse import parse_qs, quote, unquote, urlparse

import httpx

from opentrace.core.ssrf import create_safe_client, validate_safe_url_async
from opentrace.core.visual_osint import build_reverse_image_links
from opentrace.modules.email.email_deep_intel_pack import classify_email_provider
from opentrace.modules.phone.phone_expansion_pack import (
    _MENA_CARRIER_PREFIXES,
    _normalize_e164,
    _phone_format_variants,
)

_OG_TITLE_RE = re.compile(
    r'<meta[^>]+(?:property|name)=["\']og:title["\'][^>]+content=["\']([^"\']+)["\']'
    r'|<meta[^>]+content=["\']([^"\']+)["\'][^>]+(?:property|name)=["\']og:title["\']',
    re.IGNORECASE,
)
_OG_DESC_RE = re.compile(
    r'<meta[^>]+(?:property|name)=["\'](?:og:)?description["\'][^>]+content=["\']([^"\']+)["\']'
    r'|<meta[^>]+content=["\']([^"\']+)["\'][^>]+(?:property|name)=["\'](?:og:)?description["\']',
    re.IGNORECASE,
)
_OG_IMAGE_RE = re.compile(
    r'<meta[^>]+(?:property|name)=["\']og:image["\'][^>]+content=["\']([^"\']+)["\']'
    r'|<meta[^>]+content=["\']([^"\']+)["\'][^>]+(?:property|name)=["\']og:image["\']',
    re.IGNORECASE,
)
_GENERIC_SHELL_TITLES = {"instagram", "facebook", "log in", "login", "log in or sign up"}

_IG_COUNTS_RE = re.compile(
    r"([\d.,]+[KMB]?)\s+Followers,\s+([\d.,]+[KMB]?)\s+Following,\s+([\d.,]+[KMB]?)\s+Posts",
    re.IGNORECASE,
)
_FB_FOLLOWERS_RE = re.compile(
    r"([\d.,]+[KMB]?)\s+(?:followers|likes|people follow this)",
    re.IGNORECASE,
)
_TG_TITLE_RE = re.compile(
    r'<div[^>]+class=["\']tgme_page_title["\'][^>]*>(.*?)</div>',
    re.IGNORECASE | re.DOTALL,
)
_TG_EXTRA_RE = re.compile(
    r'<div[^>]+class=["\']tgme_page_extra["\'][^>]*>(.*?)</div>',
    re.IGNORECASE | re.DOTALL,
)
_TG_DESC_RE = re.compile(
    r'<div[^>]+class=["\']tgme_page_description["\'][^>]*>(.*?)</div>',
    re.IGNORECASE | re.DOTALL,
)
_TG_MSG_TEXT_RE = re.compile(
    r'<div[^>]+class=["\']tgme_widget_message_text[^"\']*["\'][^>]*>(.*?)</div>',
    re.IGNORECASE | re.DOTALL,
)
_TG_FWD_RE = re.compile(
    r'class=["\']tgme_widget_message_forwarded_from_name["\'][^>]*href=["\']([^"\']+)["\']',
    re.IGNORECASE,
)
_DDG_LINK_RE = re.compile(
    r'<a[^>]+class=["\']result__a["\'][^>]+href=["\']([^"\']+)["\'][^>]*>(.*?)</a>',
    re.IGNORECASE | re.DOTALL,
)
_DDG_SNIPPET_RE = re.compile(
    r'<a[^>]+class=["\']result__snippet["\'][^>]*>(.*?)</a>'
    r'|<div[^>]+class=["\']result__snippet["\'][^>]*>(.*?)</div>',
    re.IGNORECASE | re.DOTALL,
)
_MENTION_RE = re.compile(r"@([A-Za-z0-9_]{4,32})")
_URL_RE = re.compile(r"https?://[^\s\"'<>]{6,200}")
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_PHONE_RE = re.compile(r"^\+?[\d\s().-]{7,22}$")

_SCAM_KEYWORDS = (
    "guaranteed profit",
    "crypto giveaway",
    "send btc",
    "send usdt",
    "double your",
    "whatsapp me for investment",
    "dm for recovery",
    "official support desk",
)

_PLATFORM_DOMAINS: dict[str, str] = {
    "facebook": "facebook.com",
    "instagram": "instagram.com",
    "telegram": "t.me",
}

_WIKIDATA_PROPS: dict[str, str] = {
    "instagram": "P2003",
    "facebook": "P2013",
    "telegram": "P3789",
}


def _first_group(match: re.Match[str] | None) -> str:
    if not match:
        return ""
    for g in match.groups():
        if g:
            return html.unescape(g).strip()
    return ""


def _strip_tags(raw: str) -> str:
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", raw))).strip()


def _parse_compact_number(raw: str) -> int | None:
    s = raw.strip().replace(",", "").upper()
    if not s:
        return None
    mult = 1.0
    if s.endswith("K"):
        mult = 1_000.0
        s = s[:-1]
    elif s.endswith("M"):
        mult = 1_000_000.0
        s = s[:-1]
    elif s.endswith("B"):
        mult = 1_000_000_000.0
        s = s[:-1]
    try:
        return int(float(s) * mult)
    except ValueError:
        return None


def detect_social_input_type(raw: str, requested: str = "auto") -> str:
    """Detect whether the user entered a username, URL, email, phone number, or full name."""
    req = (requested or "auto").strip().lower()
    if req in ("username", "email", "phone", "name", "url"):
        return req
    s = raw.strip()
    if not s:
        return "username"
    if s.startswith(("http://", "https://")) or any(
        dom in s.lower() for dom in ("facebook.com/", "instagram.com/", "t.me/", "telegram.me/")
    ):
        return "url"
    if _EMAIL_RE.match(s):
        return "email"
    digits = re.sub(r"\D", "", s)
    if _PHONE_RE.match(s) and 7 <= len(digits) <= 15:
        return "phone"
    if " " in s or any(ord(ch) > 127 for ch in s):
        return "name"
    return "username"


def normalize_social_handle(platform: str, handle_or_url: str) -> str:
    """Extract clean handle/slug from either a raw username or full profile URL."""
    s = handle_or_url.strip()
    if s.startswith(("http://", "https://")):
        parsed = urlparse(s)
        parts = [p for p in parsed.path.split("/") if p]
        if parts:
            if parts[0].lower() == "s" and len(parts) > 1 and platform == "telegram":
                return parts[1].lstrip("@")
            if parts[0].lower() == "profile.php":
                return s
            return parts[0].lstrip("@")
    for prefix in (
        "www.instagram.com/",
        "instagram.com/",
        "www.facebook.com/",
        "facebook.com/",
        "m.facebook.com/",
        "t.me/s/",
        "t.me/",
        "telegram.me/",
    ):
        if s.lower().startswith(prefix):
            return s[len(prefix) :].split("/")[0].split("?")[0].lstrip("@")
    return s.lstrip("@").strip("/")


def _extract_ddg_target_url(href: str) -> str:
    """Unwrap DuckDuckGo redirect links (`//duckduckgo.com/l/?uddg=...`)."""
    raw = html.unescape(href).strip()
    if "uddg=" in raw:
        qs = parse_qs(urlparse(raw).query)
        vals = qs.get("uddg")
        if vals:
            return unquote(vals[0])
    if raw.startswith("//"):
        return f"https:{raw}"
    return raw


def _score_authenticity_signals(
    *,
    handle: str,
    followers: int | None = None,
    following: int | None = None,
    posts: int | None = None,
    avg_likes: int | None = None,
    account_age_days: int | None = None,
    bio: str = "",
) -> dict[str, Any]:
    """Compute authenticity score (0-100), verdict, and red flags from profile heuristics."""
    risk = 0
    red_flags: list[str] = []
    positive_signals: list[str] = []

    if re.search(r"\d{5,}$", handle):
        risk += 18
        red_flags.append(
            "Handle ends with 5+ consecutive digits (common in auto-generated or cloned profiles)."
        )

    engagement_rate: float | None = None
    if followers is not None and following is not None:
        if followers >= 1000 and following > followers * 2:
            risk += 15
            red_flags.append(
                "Following count significantly exceeds followers (follow-for-follow / spam pattern)."
            )
        elif followers < 50 and following > 800:
            risk += 25
            red_flags.append(
                "Extreme following-to-follower ratio (>800 following with <50 followers)."
            )
        elif followers >= 500 and following < followers:
            positive_signals.append("Organic follower-to-following balance.")

    if followers is not None and followers >= 500 and avg_likes is not None:
        engagement_rate = round((avg_likes / max(1, followers)) * 100.0, 2)
        if engagement_rate < 0.35:
            risk += 28
            red_flags.append(
                f"Suspiciously low engagement rate ({engagement_rate}% on {followers:,} followers) — possible purchased/fake followers."
            )
        elif engagement_rate > 1.5:
            positive_signals.append(f"Healthy engagement rate ({engagement_rate}%).")

    if followers is not None and followers >= 5000 and posts is not None and posts <= 3:
        risk += 25
        red_flags.append(
            f"High follower count ({followers:,}) with almost no posts ({posts}) — strong fake-follower or wiped-account indicator."
        )

    if account_age_days is not None:
        if account_age_days < 30:
            risk += 18
            red_flags.append(
                f"Very new account ({account_age_days} days old) — elevated impersonation/catfish risk."
            )
        elif account_age_days >= 365:
            positive_signals.append(
                f"Established account age ({account_age_days // 365}+ year(s))."
            )

    low_bio = bio.lower()
    matched_scam = [kw for kw in _SCAM_KEYWORDS if kw in low_bio]
    if matched_scam:
        risk += 30
        red_flags.append(
            f"High-risk scam/impersonation phrasing in bio: {', '.join(matched_scam)}."
        )

    has_signals = (
        any(x is not None for x in (followers, following, posts, avg_likes, account_age_days))
        or bool(bio.strip())
        or bool(red_flags)
        or bool(positive_signals)
    )
    if not has_signals:
        return {
            "authenticity_score": None,
            "risk_score": None,
            "verdict": "insufficient_public_data",
            "engagement_rate_pct": None,
            "red_flags": [],
            "positive_signals": [],
        }

    authenticity_score = max(0, min(100, 100 - risk))
    if authenticity_score >= 75:
        verdict = "likely_authentic"
    elif authenticity_score >= 45:
        verdict = "caution_review"
    else:
        verdict = "high_fake_or_clone_risk"

    return {
        "authenticity_score": authenticity_score,
        "risk_score": min(100, risk),
        "verdict": verdict,
        "engagement_rate_pct": engagement_rate,
        "red_flags": red_flags,
        "positive_signals": positive_signals,
    }


def _decode_bing_url(raw_href: str) -> str:
    """Decode Bing click-redirect URLs (`bing.com/ck/a?...&u=a1<base64>`)."""
    import base64

    href = html.unescape(raw_href).strip()
    if "bing.com/ck/a" in href and "u=a1" in href:
        qs = parse_qs(urlparse(href).query)
        u_vals = qs.get("u")
        if u_vals and u_vals[0].startswith("a1"):
            b64 = u_vals[0][2:]
            pad = "=" * ((4 - len(b64) % 4) % 4)
            try:
                decoded = base64.urlsafe_b64decode(b64 + pad).decode("utf-8", errors="ignore")
                if decoded.startswith(("http://", "https://")):
                    return decoded
            except Exception:
                pass
    return href


async def _query_bing_platform_index(
    client: httpx.AsyncClient,
    platform: str,
    query_terms: list[str],
) -> tuple[list[dict[str, Any]], dict[str, str]]:
    """Fallback public Bing HTML search index when DuckDuckGo throttles automated queries."""
    domain = _PLATFORM_DOMAINS[platform]
    clean_terms = [t.strip() for t in query_terms if t.strip()]
    if not clean_terms:
        return [], {"source": "Bing Public Index", "status": "skipped", "detail": "No query"}

    # Try most specific handle/term first
    expr = f'site:{domain} "{clean_terms[0]}"'
    if len(clean_terms) > 1 and clean_terms[1].lower() != clean_terms[0].lower():
        expr = f'site:{domain} ("{clean_terms[0]}" OR "{clean_terms[1]}")'
    url = f"https://www.bing.com/search?q={quote(expr)}&count=10"
    try:
        await validate_safe_url_async(url)
        resp = await client.get(url)
        if resp.status_code != 200:
            return [], {
                "source": "Bing Public Index",
                "status": f"http_{resp.status_code}",
                "detail": "Bing search returned non-200.",
            }
        body = resp.text[:350000]
        blocks = re.findall(
            r'<li\s+class="b_algo"[^>]*>(.*?)</li>', body, re.IGNORECASE | re.DOTALL
        )
        profiles: list[dict[str, Any]] = []
        seen_urls: set[str] = set()
        for blk in blocks[:10]:
            m_a = re.search(
                r'<h2[^>]*>\s*<a[^>]+href="([^"]+)"[^>]*>(.*?)</a>', blk, re.IGNORECASE | re.DOTALL
            )
            if not m_a:
                continue
            target_url = _decode_bing_url(m_a.group(1))
            if domain not in target_url.lower() or target_url in seen_urls:
                continue
            seen_urls.add(target_url)
            title = _strip_tags(m_a.group(2))
            m_p = re.search(r"<p[^>]*>(.*?)</p>", blk, re.IGNORECASE | re.DOTALL)
            snip = _strip_tags(m_p.group(1)) if m_p else ""
            extracted_handle = normalize_social_handle(platform, target_url)
            profiles.append(
                {
                    "platform": platform,
                    "handle": extracted_handle,
                    "title": title[:160],
                    "snippet": snip[:320],
                    "url": target_url,
                    "source": "Bing Public Index",
                }
            )
        return profiles, {
            "source": "Bing Public Index",
            "status": "found" if profiles else "no_match",
            "detail": f"Indexed {len(profiles)} matching {platform.title()} result(s) via Bing fallback.",
        }
    except Exception as exc:
        return [], {
            "source": "Bing Public Index",
            "status": "unavailable",
            "detail": str(exc)[:100],
        }


async def _query_email_cross_identity(
    client: httpx.AsyncClient,
    email: str,
    handle: str,
) -> tuple[list[dict[str, Any]], dict[str, Any], list[dict[str, str]]]:
    """Cross-hydrate an email address via Gravatar, GitHub, and Telegram public endpoints."""
    import hashlib

    profiles: list[dict[str, Any]] = []
    hints: dict[str, Any] = {}
    statuses: list[dict[str, str]] = []
    md5 = hashlib.md5(email.strip().lower().encode("utf-8")).hexdigest()

    # 1. Gravatar JSON profile
    grav_url = f"https://gravatar.com/{md5}.json"
    try:
        await validate_safe_url_async(grav_url)
        r = await client.get(grav_url)
        if r.status_code == 200:
            entries = r.json().get("entry") or []
            if entries and isinstance(entries[0], dict):
                e0 = entries[0]
                if e0.get("displayName"):
                    hints.setdefault("display_name", str(e0["displayName"]))
                if e0.get("aboutMe"):
                    hints.setdefault("bio", str(e0["aboutMe"]))
                if e0.get("thumbnailUrl"):
                    hints.setdefault("avatar_url", str(e0["thumbnailUrl"]))
                for acc in e0.get("accounts") or []:
                    if isinstance(acc, dict) and acc.get("url"):
                        profiles.append(
                            {
                                "platform": str(acc.get("shortname") or "social"),
                                "handle": str(acc.get("username") or handle),
                                "title": f"Gravatar linked: {acc.get('name') or acc.get('shortname')}",
                                "snippet": f"Verified linked account on Gravatar for {email}",
                                "url": str(acc["url"]),
                                "source": "Gravatar Identity",
                            }
                        )
                statuses.append(
                    {
                        "source": "Gravatar Identity",
                        "status": "found",
                        "detail": f"Resolved Gravatar profile for {email}.",
                    }
                )
        else:
            statuses.append(
                {
                    "source": "Gravatar Identity",
                    "status": "no_match",
                    "detail": "No public Gravatar profile for this email.",
                }
            )
    except Exception:
        statuses.append(
            {
                "source": "Gravatar Identity",
                "status": "unavailable",
                "detail": "Gravatar lookup unavailable.",
            }
        )

    # 2. Telegram public handle cross-check (t.me/{local_part})
    if handle and len(handle) >= 4:
        tg_url = f"https://t.me/{quote(handle)}"
        try:
            await validate_safe_url_async(tg_url)
            r = await client.get(tg_url)
            if r.status_code == 200 and "tgme_page_title" in r.text:
                m_t = re.search(r'<div class="tgme_page_title"[^>]*>(.*?)</div>', r.text, re.DOTALL)
                m_d = re.search(
                    r'<div class="tgme_page_description"[^>]*>(.*?)</div>', r.text, re.DOTALL
                )
                m_i = re.search(r'<img class="tgme_page_photo_image"[^>]+src="([^"]+)"', r.text)
                t_name = _strip_tags(m_t.group(1)) if m_t else ""
                t_bio = _strip_tags(m_d.group(1)) if m_d else ""
                if t_name and t_name.lower() != f"telegram: contact @{handle.lower()}":
                    hints.setdefault("display_name", t_name)
                    if t_bio:
                        hints.setdefault("bio", t_bio)
                    if m_i:
                        hints.setdefault("avatar_url", html.unescape(m_i.group(1)))
                    profiles.append(
                        {
                            "platform": "telegram",
                            "handle": handle,
                            "title": f"Telegram: {t_name} (@{handle})",
                            "snippet": t_bio[:240]
                            or f"Public Telegram profile matched derived handle @{handle}",
                            "url": tg_url,
                            "source": "Telegram Cross-Pivot",
                        }
                    )
                    statuses.append(
                        {
                            "source": "Telegram Handle Cross-Check",
                            "status": "found",
                            "detail": f"Public Telegram profile '{t_name}' matched @{handle}.",
                        }
                    )
                else:
                    statuses.append(
                        {
                            "source": "Telegram Handle Cross-Check",
                            "status": "no_match",
                            "detail": f"No active Telegram profile at @{handle}.",
                        }
                    )
        except Exception:
            pass

    return profiles, hints, statuses


async def _query_ddg_platform_index(
    client: httpx.AsyncClient,
    platform: str,
    query_terms: list[str],
) -> tuple[list[dict[str, Any]], dict[str, str]]:
    """Query DuckDuckGo public HTML index, automatically falling back to Bing when rate-limited."""
    domain = _PLATFORM_DOMAINS[platform]
    clean_terms = [t.strip() for t in query_terms if t.strip()]
    if not clean_terms:
        return [], {"source": "DuckDuckGo Public Index", "status": "skipped", "detail": "No query"}
    expr = f'site:{domain} "{clean_terms[0]}"'
    if len(clean_terms) > 1 and clean_terms[1].lower() != clean_terms[0].lower():
        expr = f'site:{domain} ("{clean_terms[0]}" OR "{clean_terms[1]}")'
    url = f"https://html.duckduckgo.com/html/?q={quote(expr)}"
    try:
        await validate_safe_url_async(url)
        resp = await client.get(url)
        if resp.status_code == 202:
            bing_profiles, bing_status = await _query_bing_platform_index(
                client, platform, clean_terms
            )
            if bing_profiles:
                return bing_profiles, bing_status
            return [], bing_status
        if resp.status_code != 200 or "result__a" not in resp.text:
            bing_profiles, bing_status = await _query_bing_platform_index(
                client, platform, clean_terms
            )
            if bing_profiles:
                return bing_profiles, bing_status
            return [], {
                "source": "DuckDuckGo Public Index",
                "status": "no_match" if resp.status_code == 200 else f"http_{resp.status_code}",
                "detail": "No indexed profile cards returned (DDG + Bing checked).",
            }
        body = resp.text[:262144]
        links = _DDG_LINK_RE.findall(body)
        snippets = _DDG_SNIPPET_RE.findall(body)
        profiles: list[dict[str, Any]] = []
        seen_urls: set[str] = set()
        for idx, (raw_href, raw_title) in enumerate(links[:8]):
            target_url = _extract_ddg_target_url(raw_href)
            if domain not in target_url.lower() or target_url in seen_urls:
                continue
            seen_urls.add(target_url)
            title = _strip_tags(raw_title)
            snip = ""
            if idx < len(snippets):
                snip = _strip_tags(snippets[idx][0] or snippets[idx][1])
            extracted_handle = normalize_social_handle(platform, target_url)
            profiles.append(
                {
                    "platform": platform,
                    "handle": extracted_handle,
                    "title": title[:160],
                    "snippet": snip[:320],
                    "url": target_url,
                    "source": "DuckDuckGo Index",
                }
            )
        return profiles, {
            "source": "DuckDuckGo Public Index",
            "status": "found" if profiles else "no_match",
            "detail": f"Indexed {len(profiles)} matching {platform.title()} result(s).",
        }
    except Exception as exc:
        return [], {
            "source": "DuckDuckGo Public Index",
            "status": "unavailable",
            "detail": str(exc)[:100],
        }


async def _query_wayback_cdx(
    client: httpx.AsyncClient,
    platform: str,
    handle: str,
) -> tuple[dict[str, Any], dict[str, str]]:
    """Query Internet Archive Wayback Machine CDX for earliest/latest public snapshots."""
    if not handle or " " in handle or "@" in handle:
        return {}, {
            "source": "Wayback Machine CDX",
            "status": "skipped",
            "detail": "Requires canonical handle",
        }
    domain = _PLATFORM_DOMAINS[platform]
    target_path = f"{domain}/{handle}"
    url = (
        f"https://web.archive.org/cdx/search/cdx?url={quote(target_path)}"
        "&output=json&fl=timestamp,statuscode,original&collapse=timestamp:6&limit=25"
    )
    try:
        await validate_safe_url_async(url)
        resp = await client.get(url)
        if resp.status_code != 200:
            return {}, {
                "source": "Wayback Machine CDX",
                "status": f"http_{resp.status_code}",
                "detail": "Archive lookup returned non-200.",
            }
        data = resp.json()
        if not isinstance(data, list) or len(data) < 2:
            return {}, {
                "source": "Wayback Machine CDX",
                "status": "no_match",
                "detail": "No public snapshots archived.",
            }
        rows = [r for r in data[1:] if isinstance(r, list) and len(r) >= 3]
        if not rows:
            return {}, {
                "source": "Wayback Machine CDX",
                "status": "no_match",
                "detail": "No public snapshots archived.",
            }
        first_ts = str(rows[0][0])
        last_ts = str(rows[-1][0])
        first_date = (
            f"{first_ts[:4]}-{first_ts[4:6]}-{first_ts[6:8]}" if len(first_ts) >= 8 else first_ts
        )
        last_date = f"{last_ts[:4]}-{last_ts[4:6]}-{last_ts[6:8]}" if len(last_ts) >= 8 else last_ts
        est_age_days: int | None = None
        if len(first_ts) >= 8:
            try:
                dt = datetime.strptime(first_ts[:8], "%Y%m%d").replace(tzinfo=UTC)
                est_age_days = max(0, (datetime.now(UTC) - dt).days)
            except ValueError:
                est_age_days = None
        archive_url = f"https://web.archive.org/web/{first_ts}/{rows[0][2]}"
        return {
            "first_archived": first_date,
            "last_archived": last_date,
            "snapshot_count": len(rows),
            "estimated_min_age_days": est_age_days,
            "archive_url": archive_url,
        }, {
            "source": "Wayback Machine CDX",
            "status": "found",
            "detail": f"{len(rows)} snapshot(s) since {first_date}.",
        }
    except Exception as exc:
        return {}, {
            "source": "Wayback Machine CDX",
            "status": "unavailable",
            "detail": str(exc)[:100],
        }


async def _query_wikidata_social_ids(
    client: httpx.AsyncClient,
    platform: str,
    query: str,
) -> tuple[dict[str, Any], dict[str, str]]:
    """Resolve official social IDs (P2003 Instagram, P2013 Facebook, P3789 Telegram) from Wikidata."""
    clean = query.strip()
    if len(clean) < 3:
        return {}, {
            "source": "Wikidata Official IDs",
            "status": "skipped",
            "detail": "Query too short",
        }
    search_url = (
        "https://www.wikidata.org/w/api.php?action=wbsearchentities"
        f"&search={quote(clean)}&language=en&format=json&limit=3"
    )
    wiki_headers = {
        "User-Agent": "OpenTrace-OSINT/1.0 (https://github.com/yut3ev/OpenTrace; public-osint)",
        "Accept": "application/json",
    }
    try:
        await validate_safe_url_async(search_url)
        sr = await client.get(search_url, headers=wiki_headers)
        if sr.status_code != 200:
            return {}, {
                "source": "Wikidata Official IDs",
                "status": f"http_{sr.status_code}",
                "detail": "Search failed.",
            }
        s_json = sr.json()
        hits = s_json.get("search") if isinstance(s_json, dict) else None
        if not isinstance(hits, list) or not hits:
            return {}, {
                "source": "Wikidata Official IDs",
                "status": "no_match",
                "detail": "No public Wikidata entity matched.",
            }
        qid = str(hits[0].get("id") or "")
        if not qid:
            return {}, {
                "source": "Wikidata Official IDs",
                "status": "no_match",
                "detail": "No entity ID.",
            }
        ent_url = (
            f"https://www.wikidata.org/w/api.php?action=wbgetentities&ids={quote(qid)}"
            "&props=labels|descriptions|claims&languages=en&format=json"
        )
        await validate_safe_url_async(ent_url)
        er = await client.get(ent_url, headers=wiki_headers)
        if er.status_code != 200:
            return {}, {
                "source": "Wikidata Official IDs",
                "status": f"http_{er.status_code}",
                "detail": "Entity fetch failed.",
            }
        e_json = er.json()
        entities_obj = e_json.get("entities") if isinstance(e_json, dict) else None
        entity = entities_obj.get(qid) if isinstance(entities_obj, dict) else None
        if not isinstance(entity, dict):
            return {}, {
                "source": "Wikidata Official IDs",
                "status": "no_match",
                "detail": "Empty entity",
            }
        raw_claims = entity.get("claims")
        claims: dict[str, Any] = raw_claims if isinstance(raw_claims, dict) else {}

        def _claim_val(prop: str) -> str | None:
            arr = claims.get(prop)
            if isinstance(arr, list) and arr:
                mainsnak = arr[0].get("mainsnak") if isinstance(arr[0], dict) else None
                dv = mainsnak.get("datavalue") if isinstance(mainsnak, dict) else None
                val = dv.get("value") if isinstance(dv, dict) else None
                if isinstance(val, str) and val.strip():
                    return val.strip()
            return None

        resolved: dict[str, str] = {}
        for p_name, p_code in _WIKIDATA_PROPS.items():
            v = _claim_val(p_code)
            if v:
                resolved[p_name] = v
        p18_img = _claim_val("P18")
        portrait_url = (
            f"https://commons.wikimedia.org/wiki/Special:FilePath/{quote(p18_img)}?width=320"
            if p18_img
            else None
        )
        label_en = ""
        labels = entity.get("labels")
        if isinstance(labels, dict) and isinstance(labels.get("en"), dict):
            label_en = str(labels["en"].get("value") or "")
        desc_en = ""
        descs = entity.get("descriptions")
        if isinstance(descs, dict) and isinstance(descs.get("en"), dict):
            desc_en = str(descs["en"].get("value") or "")

        target_handle = resolved.get(platform)
        if not resolved and not portrait_url:
            return {}, {
                "source": "Wikidata Official IDs",
                "status": "no_match",
                "detail": f"Matched '{label_en or qid}' but no social IDs linked.",
            }
        return {
            "qid": qid,
            "label": label_en,
            "description": desc_en,
            "social_handles": resolved,
            "matched_platform_handle": target_handle,
            "portrait_url": portrait_url,
        }, {
            "source": "Wikidata Official IDs",
            "status": "found",
            "detail": f"Resolved official IDs for {label_en or qid}: {', '.join(f'{k}:@{v}' for k, v in resolved.items()) or 'portrait'}.",
        }
    except Exception as exc:
        return {}, {
            "source": "Wikidata Official IDs",
            "status": "unavailable",
            "detail": str(exc)[:100],
        }


async def _query_public_avatar_fallback(
    client: httpx.AsyncClient,
    platform: str,
    handle: str,
    email: str | None = None,
) -> tuple[str | None, dict[str, str]]:
    """Recover public avatar via Gravatar (for email) or Unavatar (for social handle)."""
    candidates: list[tuple[str, str]] = []
    if email:
        md5_hex = hashlib.md5(email.strip().lower().encode("utf-8")).hexdigest()
        candidates.append(("Gravatar", f"https://www.gravatar.com/avatar/{md5_hex}?d=404&s=256"))
    if handle and " " not in handle and "@" not in handle and platform in ("instagram", "telegram"):
        candidates.append(
            ("Unavatar", f"https://unavatar.io/{platform}/{quote(handle)}?fallback=false")
        )
    for src_name, url in candidates:
        try:
            await validate_safe_url_async(url)
            resp = await client.head(url)
            ctype = resp.headers.get("content-type", "").lower()
            if resp.status_code == 200 and "image/" in ctype:
                return url, {
                    "source": f"Public Avatar ({src_name})",
                    "status": "found",
                    "detail": f"Verified public avatar image via {src_name}.",
                }
        except Exception:
            continue
    return None, {
        "source": "Public Avatar Resolver",
        "status": "no_match",
        "detail": "No fallback public avatar image found.",
    }


def _build_pivot_links(
    platform: str,
    raw_query: str,
    handle: str,
    input_type: str,
    phone_digits: str = "",
) -> dict[str, str]:
    """Generate platform-specific lawful OSINT pivot links for immediate analyst follow-up."""
    domain = _PLATFORM_DOMAINS[platform]
    term = raw_query.strip()
    exact_q = f'site:{domain} "{term}"'
    plain_q = f"site:{domain} {term}"
    links: dict[str, str] = {
        "google_platform_dork": f"https://www.google.com/search?q={quote(exact_q)}",
        "duckduckgo_platform_dork": f"https://duckduckgo.com/?q={quote(exact_q)}",
        "yandex_platform_dork": f"https://yandex.com/search/?text={quote(plain_q)}",
    }
    if handle and " " not in handle:
        links["wayback_archive"] = f"https://web.archive.org/web/*/{domain}/{quote(handle)}"
    if platform in ("facebook", "instagram"):
        links["meta_ad_library"] = (
            f"https://www.facebook.com/ads/library/?active_status=all&ad_type=all&country=ALL&q={quote(term)}"
        )
    if platform == "telegram":
        if handle and " " not in handle:
            links["tgstat_channel"] = f"https://tgstat.com/channel/@{quote(handle)}"
            links["telemetr_search"] = f"https://telemetr.io/en/channels?search={quote(handle)}"
        else:
            links["telemetr_search"] = f"https://telemetr.io/en/channels?search={quote(term)}"
    if input_type == "phone" and phone_digits:
        links["telegram_phone_bridge"] = f"https://t.me/+{phone_digits}"
        links["whatsapp_phone_bridge"] = f"https://wa.me/{phone_digits}"
    return links


async def analyze_social_account(
    platform: str,
    handle_or_url: str,
    *,
    input_type: str = "auto",
    followers: int | None = None,
    following: int | None = None,
    posts: int | None = None,
    avg_likes: int | None = None,
    account_age_days: int | None = None,
    bio_override: str | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> dict[str, Any]:
    """Run multi-source public OSINT metadata & authenticity analysis for Facebook, Instagram, or Telegram."""
    plat = platform.strip().lower()
    if plat not in ("facebook", "instagram", "telegram"):
        raise ValueError("platform must be one of: facebook, instagram, telegram")

    raw_input = handle_or_url.strip()
    if not raw_input:
        raise ValueError("handle_or_url must not be empty")

    detected_type = detect_social_input_type(raw_input, input_type)
    identity_context: dict[str, Any] = {
        "input_type": detected_type,
        "raw_query": raw_input,
        "derived_handles": [],
    }
    phone_digits = ""
    email_addr: str | None = None
    search_terms: list[str] = [raw_input]

    if detected_type == "email":
        email_addr = raw_input.lower()
        prov = classify_email_provider(email_addr)
        clean_handle = str(prov.get("clean_handle") or email_addr.split("@")[0])
        handle = clean_handle
        identity_context.update(
            {
                "email": email_addr,
                "provider_family": prov.get("family"),
                "provider_label": prov.get("provider_label"),
                "canonical_email": prov.get("canonical_email"),
                "derived_handles": list(
                    dict.fromkeys(
                        [
                            clean_handle,
                            re.sub(r"[._-]+", "", clean_handle),
                            email_addr.split("@")[0],
                        ]
                    )
                ),
            }
        )
        search_terms = [email_addr, clean_handle]
    elif detected_type == "phone":
        e164, phone_digits = _normalize_e164(raw_input)
        variants = _phone_format_variants(e164, phone_digits)
        carrier_info: dict[str, str] = {}
        for prefix, country, carrier, line_type in sorted(
            _MENA_CARRIER_PREFIXES, key=lambda x: len(x[0]), reverse=True
        ):
            if e164.startswith(prefix):
                carrier_info = {
                    "country": country,
                    "carrier": carrier,
                    "line_type": line_type,
                }
                break
        handle = f"+{phone_digits}" if phone_digits else raw_input
        identity_context.update(
            {
                "e164": e164,
                "digits": phone_digits,
                "variants": variants[:4],
                **carrier_info,
            }
        )
        search_terms = [e164, phone_digits]
    elif detected_type == "name":
        slug_guess = re.sub(r"\s+", "", raw_input.lower())
        handle = raw_input
        identity_context["derived_handles"] = [
            re.sub(r"\s+", ".", raw_input.lower()),
            re.sub(r"\s+", "_", raw_input.lower()),
            slug_guess,
        ]
        search_terms = [raw_input]
    else:
        handle = normalize_social_handle(plat, raw_input)
        if not handle:
            raise ValueError("handle_or_url must not be empty")
        search_terms = [handle]

    client_kwargs: dict[str, Any] = {
        "timeout": httpx.Timeout(7.0, connect=3.5),
        "follow_redirects": True,
        "headers": {
            "User-Agent": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
            ),
            "Accept-Language": "en-US,en;q=0.9",
        },
    }
    if transport is not None:
        client_kwargs["transport"] = transport

    def _build_profile_url(target_handle: str) -> str:
        if plat == "telegram":
            return f"https://t.me/{quote(target_handle)}"
        if plat == "instagram":
            return f"https://www.instagram.com/{quote(target_handle)}/"
        return f"https://www.facebook.com/{quote(target_handle)}"

    fallback_search_q = f'site:{_PLATFORM_DOMAINS[plat]} "{raw_input}"'
    profile_url = (
        f"https://t.me/+{phone_digits}"
        if (plat == "telegram" and detected_type == "phone" and phone_digits)
        else (
            f"https://www.google.com/search?q={quote(fallback_search_q)}"
            if detected_type in ("name", "phone")
            else _build_profile_url(handle)
        )
    )

    access_status = "public_metadata_fetched"
    display_name: str | None = None
    bio = bio_override or ""
    avatar_url: str | None = None
    verified = False
    entity_kind = "profile"
    subscribers_or_members: int | None = followers
    recent_posts: list[str] = []
    mentioned_handles: list[str] = []
    forwarded_channels: list[str] = []
    outbound_links: list[str] = []
    discovered_profiles: list[dict[str, Any]] = []
    sources_checked: list[dict[str, str]] = []
    archive_intel: dict[str, Any] = {}

    async with create_safe_client(**client_kwargs) as client:
        # Step 1: For Name queries, check Wikidata first to see if an official handle exists
        wd_data: dict[str, Any] = {}
        wd_status: dict[str, str] = {
            "source": "Wikidata Official IDs",
            "status": "skipped",
            "detail": "Not queried",
        }
        if detected_type in ("name", "username"):
            wd_data, wd_status = await _query_wikidata_social_ids(client, plat, raw_input)
            sources_checked.append(wd_status)
            matched_wd = wd_data.get("matched_platform_handle")
            if isinstance(matched_wd, str) and matched_wd:
                if detected_type == "name":
                    handle = matched_wd
                    profile_url = _build_profile_url(handle)
                if not display_name and wd_data.get("label"):
                    display_name = str(wd_data["label"])
                if not bio and wd_data.get("description"):
                    bio = str(wd_data["description"])
                if not avatar_url and wd_data.get("portrait_url"):
                    avatar_url = str(wd_data["portrait_url"])
                discovered_profiles.append(
                    {
                        "platform": plat,
                        "handle": matched_wd,
                        "title": str(wd_data.get("label") or matched_wd),
                        "snippet": str(wd_data.get("description") or "Official Wikidata social ID"),
                        "url": _build_profile_url(matched_wd),
                        "source": "Wikidata Official ID",
                    }
                )

        # Step 2: Direct public metadata fetch (when we have a concrete handle or Telegram phone)
        direct_fetchable = detected_type in ("username", "url", "email") or (
            detected_type == "name" and handle != raw_input
        )
        if direct_fetchable:
            await validate_safe_url_async(profile_url)
            if plat == "telegram":
                try:
                    resp = await client.get(profile_url)
                    if resp.status_code != 200:
                        access_status = f"http_{resp.status_code}"
                    else:
                        body = resp.text[:131072]
                        m_t = _TG_TITLE_RE.search(body)
                        m_e = _TG_EXTRA_RE.search(body)
                        m_d = _TG_DESC_RE.search(body)
                        m_img = _OG_IMAGE_RE.search(body)
                        if m_t:
                            display_name = _strip_tags(m_t.group(1))
                        if m_d and not bio:
                            bio = _strip_tags(m_d.group(1))
                        if m_img:
                            avatar_url = _first_group(m_img) or None
                        if "verified-icon" in body or "tgme_page_verified" in body:
                            verified = True
                        extra_txt = _strip_tags(m_e.group(1)) if m_e else ""
                        low_extra = extra_txt.lower()
                        if "subscriber" in low_extra:
                            entity_kind = "channel"
                            m_num = re.search(r"([\d\s,]+)\s+subscriber", low_extra)
                            if m_num:
                                subscribers_or_members = int(re.sub(r"[^\d]", "", m_num.group(1)))
                        elif "member" in low_extra:
                            entity_kind = "group"
                            m_num = re.search(r"([\d\s,]+)\s+member", low_extra)
                            if m_num:
                                subscribers_or_members = int(re.sub(r"[^\d]", "", m_num.group(1)))
                        elif handle.lower().endswith("bot"):
                            entity_kind = "bot"
                        else:
                            entity_kind = "user"

                        stream_url = f"https://t.me/s/{quote(handle)}"
                        await validate_safe_url_async(stream_url)
                        try:
                            sr = await client.get(stream_url)
                            if sr.status_code == 200 and sr.text:
                                s_body = sr.text[:262144]
                                for raw_msg in _TG_MSG_TEXT_RE.findall(s_body)[-10:]:
                                    txt = _strip_tags(raw_msg)
                                    if txt:
                                        recent_posts.append(txt[:220])
                                        for mh in _MENTION_RE.findall(txt):
                                            if (
                                                mh.lower() != handle.lower()
                                                and mh not in mentioned_handles
                                            ):
                                                mentioned_handles.append(mh)
                                        for lnk in _URL_RE.findall(txt):
                                            if "t.me/" not in lnk and lnk not in outbound_links:
                                                outbound_links.append(lnk)
                                for fwd in _TG_FWD_RE.findall(s_body):
                                    if fwd not in forwarded_channels:
                                        forwarded_channels.append(fwd)
                        except Exception:
                            pass
                    sources_checked.append(
                        {
                            "source": "Telegram Public Web (t.me)",
                            "status": "found"
                            if (display_name or subscribers_or_members is not None or recent_posts)
                            else access_status,
                            "detail": f"Direct check on t.me/{handle}.",
                        }
                    )
                except Exception:
                    access_status = "unreachable"
                    sources_checked.append(
                        {
                            "source": "Telegram Public Web (t.me)",
                            "status": "unreachable",
                            "detail": "Direct request failed.",
                        }
                    )
            else:
                try:
                    resp = await client.get(profile_url)
                    if resp.status_code in (401, 403, 429):
                        access_status = "login_wall_or_rate_limited"
                    elif resp.status_code == 404:
                        access_status = "not_found"
                    elif resp.status_code == 200:
                        body = resp.text[:131072]
                        t_val = _first_group(_OG_TITLE_RE.search(body))
                        d_val = _first_group(_OG_DESC_RE.search(body))
                        i_val = _first_group(_OG_IMAGE_RE.search(body))
                        if t_val and t_val.lower() not in _GENERIC_SHELL_TITLES:
                            display_name = t_val
                        if d_val and "create an account or log in" not in d_val.lower():
                            if not bio:
                                bio = d_val
                            m_ig = _IG_COUNTS_RE.search(d_val)
                            if m_ig:
                                if followers is None:
                                    followers = _parse_compact_number(m_ig.group(1))
                                if following is None:
                                    following = _parse_compact_number(m_ig.group(2))
                                if posts is None:
                                    posts = _parse_compact_number(m_ig.group(3))
                            elif plat == "facebook" and followers is None:
                                m_fb = _FB_FOLLOWERS_RE.search(d_val)
                                if m_fb:
                                    followers = _parse_compact_number(m_fb.group(1))
                        if i_val and not any(
                            bad in i_val.lower()
                            for bad in (
                                "static.cdninstagram.com",
                                "fb_icon",
                                "facebook.com/images",
                                "rsrc.php",
                            )
                        ):
                            avatar_url = i_val
                        got_any_public_data = any(
                            [
                                display_name,
                                bio,
                                avatar_url,
                                followers is not None,
                                following is not None,
                                posts is not None,
                            ]
                        )
                        if not got_any_public_data:
                            access_status = "login_wall_or_restricted"
                    sources_checked.append(
                        {
                            "source": f"{plat.title()} Direct OpenGraph",
                            "status": "found"
                            if access_status == "public_metadata_fetched"
                            else access_status,
                            "detail": f"Direct public HTML inspection on {_PLATFORM_DOMAINS[plat]}.",
                        }
                    )
                except Exception:
                    access_status = "unreachable"
                    sources_checked.append(
                        {
                            "source": f"{plat.title()} Direct OpenGraph",
                            "status": "unreachable",
                            "detail": "Direct request failed.",
                        }
                    )
        else:
            access_status = "discovery_mode"

        # Step 3: Concurrent multi-source enrichment (DuckDuckGo+Bing index + Wayback CDX + Public Avatar + Email Cross-Identity)
        ddg_task = _query_ddg_platform_index(client, plat, search_terms)
        wb_task = _query_wayback_cdx(client, plat, handle)
        av_task = (
            _query_public_avatar_fallback(client, plat, handle, email=email_addr)
            if not avatar_url
            else asyncio.sleep(0, result=(avatar_url, None))
        )
        em_task = (
            _query_email_cross_identity(client, email_addr, handle)
            if email_addr
            else asyncio.sleep(0, result=([], {}, []))
        )
        (
            (ddg_profiles, ddg_status),
            (wb_data, wb_status),
            (fallback_av, av_status),
            (em_profiles, em_hints, em_statuses),
        ) = await asyncio.gather(ddg_task, wb_task, av_task, em_task)
        sources_checked.append(ddg_status)
        sources_checked.append(wb_status)
        if av_status:
            sources_checked.append(av_status)
        sources_checked.extend(em_statuses)

        if em_hints:
            if not display_name and em_hints.get("display_name"):
                display_name = str(em_hints["display_name"])
            if not bio and em_hints.get("bio"):
                bio = str(em_hints["bio"])
            if not avatar_url and em_hints.get("avatar_url"):
                avatar_url = str(em_hints["avatar_url"])
        for ep in em_profiles:
            if ep["url"] not in {p["url"] for p in discovered_profiles}:
                discovered_profiles.append(ep)

        if fallback_av and not avatar_url:
            avatar_url = fallback_av

        if wb_data:
            archive_intel = wb_data
            if account_age_days is None and isinstance(wb_data.get("estimated_min_age_days"), int):
                account_age_days = wb_data["estimated_min_age_days"]

        # Merge DuckDuckGo indexed profile cards & hydrate missing bio/metrics from indexed snippet!
        existing_urls = {p["url"] for p in discovered_profiles}
        for prof in ddg_profiles:
            if prof["url"] not in existing_urls:
                discovered_profiles.append(prof)
                existing_urls.add(prof["url"])

        if ddg_profiles:
            best = next(
                (p for p in ddg_profiles if p["handle"].lower() == handle.lower()),
                ddg_profiles[0],
            )
            if detected_type in ("name", "phone", "email") and best.get("handle"):
                handle = best["handle"]
                profile_url = best["url"]
            if not display_name and best.get("title"):
                display_name = best["title"].split("•")[0].split("|")[0].strip()
            snip = str(best.get("snippet") or "")
            if snip:
                if not bio:
                    bio = snip
                m_ig = _IG_COUNTS_RE.search(snip)
                if m_ig:
                    if followers is None:
                        followers = _parse_compact_number(m_ig.group(1))
                    if following is None:
                        following = _parse_compact_number(m_ig.group(2))
                    if posts is None:
                        posts = _parse_compact_number(m_ig.group(3))
                elif plat == "facebook" and followers is None:
                    m_fb = _FB_FOLLOWERS_RE.search(snip)
                    if m_fb:
                        followers = _parse_compact_number(m_fb.group(1))
            if access_status in (
                "login_wall_or_restricted",
                "login_wall_or_rate_limited",
                "discovery_mode",
            ):
                access_status = "indexed_public_metadata"

    for mh in _MENTION_RE.findall(bio):
        if mh.lower() != handle.lower() and mh not in mentioned_handles:
            mentioned_handles.append(mh)
    for lnk in _URL_RE.findall(bio):
        if lnk not in outbound_links:
            outbound_links.append(lnk)

    auth = _score_authenticity_signals(
        handle=handle,
        followers=subscribers_or_members if plat == "telegram" else followers,
        following=following,
        posts=posts if posts is not None else (len(recent_posts) if recent_posts else None),
        avg_likes=avg_likes,
        account_age_days=account_age_days,
        bio=bio,
    )
    if verified:
        auth["positive_signals"].append(f"Official {plat.title()} verified badge detected.")
        if auth["authenticity_score"] is not None:
            auth["authenticity_score"] = min(100, auth["authenticity_score"] + 15)
        else:
            auth["authenticity_score"] = 90
            auth["risk_score"] = 10
            auth["verdict"] = "likely_authentic"
    if archive_intel.get("first_archived"):
        auth["positive_signals"].append(
            f"Publicly archived on Wayback Machine since {archive_intel['first_archived']}."
        )

    note: str | None = None
    if access_status in ("login_wall_or_restricted", "login_wall_or_rate_limited"):
        note = (
            f"{plat.title()} restricted direct unauthenticated HTML behind a login wall. "
            "Use the discovered search pivots below or enter observed counts in '+ Observed metrics (optional)' "
            "to run the Authenticity & Fake-Follower scoring engine."
        )
    elif access_status == "indexed_public_metadata":
        note = (
            f"Direct {plat.title()} page was login-walled, so OpenTrace hydrated public metadata "
            "from indexed public search & archive sources."
        )

    pivot_links = _build_pivot_links(plat, raw_input, handle, detected_type, phone_digits)

    return {
        "platform": plat,
        "handle": handle,
        "input_type": detected_type,
        "identity_context": identity_context,
        "profile_url": profile_url,
        "access_status": access_status,
        "note": note,
        "entity_kind": entity_kind,
        "verified": verified,
        "display_name": display_name,
        "bio": bio[:500],
        "avatar_url": avatar_url,
        "avatar_reverse_search": build_reverse_image_links(avatar_url) if avatar_url else {},
        "metrics": {
            "followers_or_subscribers": subscribers_or_members if plat == "telegram" else followers,
            "following": following,
            "posts": posts if posts is not None else (len(recent_posts) if recent_posts else None),
            "avg_likes": avg_likes,
            "account_age_days": account_age_days,
        },
        "authenticity": auth,
        "relationships": {
            "mentioned_handles": mentioned_handles[:15],
            "forwarded_channels": forwarded_channels[:10],
            "outbound_links": outbound_links[:15],
        },
        "recent_public_posts": recent_posts[:8],
        "discovered_profiles": discovered_profiles[:8],
        "sources_checked": sources_checked,
        "archive_intel": archive_intel,
        "pivot_links": pivot_links,
    }
