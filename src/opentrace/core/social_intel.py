"""Social Profile Deep Intel & Authenticity Analyzer for Facebook, Instagram, and Telegram."""

from __future__ import annotations

import html
import re
from typing import Any
from urllib.parse import quote, urlparse

import httpx

from opentrace.core.ssrf import create_safe_client, validate_safe_url_async
from opentrace.core.visual_osint import build_reverse_image_links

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


def _first_group(match: re.Match[str] | None) -> str:
    if not match:
        return ""
    for g in match.groups():
        if g:
            return html.unescape(g).strip()
    return ""


_IG_COUNTS_RE = re.compile(
    r"([\d.,]+[KMB]?)\s+Followers,\s+([\d.,]+[KMB]?)\s+Following,\s+([\d.,]+[KMB]?)\s+Posts",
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
_MENTION_RE = re.compile(r"@([A-Za-z0-9_]{4,32})")
_URL_RE = re.compile(r"https?://[^\s\"'<>]{6,200}")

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
    return s.lstrip("@").strip("/")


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

    # 1. Handle entropy / trailing random digit check (common in cloned/bot accounts)
    if re.search(r"\d{5,}$", handle):
        risk += 18
        red_flags.append(
            "Handle ends with 5+ consecutive digits (common in auto-generated or cloned profiles)."
        )

    # 2. Follower / Following / Engagement heuristics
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

    # 3. Bio scam / impersonation phrasing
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


async def analyze_social_account(
    platform: str,
    handle_or_url: str,
    *,
    followers: int | None = None,
    following: int | None = None,
    posts: int | None = None,
    avg_likes: int | None = None,
    account_age_days: int | None = None,
    bio_override: str | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> dict[str, Any]:
    """Run public OSINT metadata & authenticity analysis for Facebook, Instagram, or Telegram."""
    plat = platform.strip().lower()
    if plat not in ("facebook", "instagram", "telegram"):
        raise ValueError("platform must be one of: facebook, instagram, telegram")

    handle = normalize_social_handle(plat, handle_or_url)
    if not handle:
        raise ValueError("handle_or_url must not be empty")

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

    profile_url = (
        f"https://t.me/{quote(handle)}"
        if plat == "telegram"
        else (
            f"https://www.instagram.com/{quote(handle)}/"
            if plat == "instagram"
            else f"https://www.facebook.com/{quote(handle)}"
        )
    )
    await validate_safe_url_async(profile_url)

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

    async with create_safe_client(**client_kwargs) as client:
        if plat == "telegram":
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

                # Fetch public channel preview stream t.me/s/{handle} for content & relationship evidence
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
                                    if mh.lower() != handle.lower() and mh not in mentioned_handles:
                                        mentioned_handles.append(mh)
                                for lnk in _URL_RE.findall(txt):
                                    if "t.me/" not in lnk and lnk not in outbound_links:
                                        outbound_links.append(lnk)
                        for fwd in _TG_FWD_RE.findall(s_body):
                            if fwd not in forwarded_channels:
                                forwarded_channels.append(fwd)
                except Exception:
                    pass

        else:
            # Instagram & Facebook: strictly public OpenGraph metadata inspection (no login-wall bypass)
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
                    if i_val and "static.cdninstagram.com" not in i_val.lower():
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
            except Exception:
                access_status = "unreachable"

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

    note: str | None = None
    if access_status in ("login_wall_or_restricted", "login_wall_or_rate_limited"):
        note = (
            f"{plat.title()} restricted unauthenticated public metadata behind a login wall. "
            "Open the profile directly and enter observed counts (Followers, Following, Posts, Avg Likes, Bio) "
            "in '+ Observed metrics (optional)' to run the Authenticity & Fake-Follower analysis."
        )

    return {
        "platform": plat,
        "handle": handle,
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
    }
