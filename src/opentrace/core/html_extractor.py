"""High-performance HTML metadata, OpenGraph, Twitter Card, and JSON-LD profile extractor with anti-bot and false-positive guards."""

from __future__ import annotations

import html
import json
import re
import urllib.parse
from typing import Any

# Regex patterns for fast, robust metadata extraction without heavy dependencies
OG_PATTERN = re.compile(
    r'<meta\s+(?:property|name)=["\'](og:[a-zA-Z0-9_:]+|twitter:[a-zA-Z0-9_:]+|description|author)["\']\s+content=["\'](.*?)["\']',
    re.IGNORECASE | re.DOTALL,
)
OG_PATTERN_ALT = re.compile(
    r'<meta\s+content=["\'](.*?)["\']\s+(?:property|name)=["\'](og:[a-zA-Z0-9_:]+|twitter:[a-zA-Z0-9_:]+|description|author)["\']',
    re.IGNORECASE | re.DOTALL,
)
TITLE_PATTERN = re.compile(r"<title(?:\s+[^>]*)?>(.*?)</title>", re.IGNORECASE | re.DOTALL)
CANONICAL_PATTERN = re.compile(
    r'<link\s+[^>]*rel=["\']canonical["\'][^>]*href=["\'](.*?)["\']', re.IGNORECASE
)
JSON_LD_PATTERN = re.compile(
    r'<script\s+[^>]*type=["\']application/ld\+json["\'][^>]*>(.*?)</script>',
    re.IGNORECASE | re.DOTALL,
)

# Signatures for automated bot-protection and CAPTCHA challenge pages
CAPTCHA_INDICATORS = [
    ("cf-challenge", "Cloudflare Challenge"),
    ("cf-turnstile", "Cloudflare Turnstile"),
    ("challenge-platform", "Cloudflare Challenge Platform"),
    ("just a moment...", "Cloudflare Browser Verification"),
    ("attention required! | cloudflare", "Cloudflare Security Block"),
    ("g-recaptcha", "Google reCAPTCHA"),
    ("recaptcha/api.js", "Google reCAPTCHA"),
    ("hcaptcha.com", "hCaptcha Challenge"),
    ("validatecaptcha", "Captcha Verification"),
    ("verify you are human", "Human Verification Challenge"),
    ("verify that you are a human", "Human Verification Challenge"),
    ("our systems have detected unusual traffic", "Google Bot Interception"),
    ("unusual traffic from your computer network", "Google Bot Interception"),
    ("datadome", "DataDome Bot Protection"),
    ("perimeterx", "PerimeterX Bot Challenge"),
    ("px-captcha", "PerimeterX Captcha"),
    ("security check to access", "Generic Security Challenge"),
    ("checking your browser before accessing", "Browser Integrity Check"),
    ("enable javascript and cookies to continue", "Bot Protection Gate"),
    ("press & hold to confirm you are", "PerimeterX Press & Hold"),
]

# Common generic platform marketing phrases that must NEVER be extracted as user bios
PLATFORM_BOILERPLATE_PHRASES = [
    "a computer science portal for geeks",
    "is the largest, most trusted online community for developers",
    "question and answer site for professional and enthusiast programmers",
    "a question and answer site for",
    "is where over 100 million developers shape the future",
    "is a place to gain and share knowledge",
    "join linkedin to view full profile",
    "share your videos with friends, family",
    "watch videos, listen to music",
    "create an account or log in to",
    "create an account or log into",
    "the free encyclopedia that anyone can edit",
    "sign up for a free account to",
    "log in to see photos and videos",
    "log in to view profile",
    "log in to continue",
    "join today to explore",
    "see what people are saying",
    "connect with friends and the world around you",
    "official website of",
    "an error occurred while processing your request",
    "discover recipes, home ideas, style inspiration",
    "listen to music, podcasts, and audiobooks",
]


# Universal soft-404, dead-site shutdown, and forum directory phrases that must NEVER be marked FOUND
UNIVERSAL_SOFT_404_PHRASES = (
    "the page you are trying to get to doesn't exist",
    "the page you are looking for doesn't exist",
    "the page you requested could not be found",
    "this page isn't available",
    "this page is not available",
    "sorry, this page isn't available",
    "it looks like we've lost this page",
    "we've lost this page",
    "this is awkward",
    "ha chiuso i battenti",
    "has shut down",
    "has been shut down",
    "permanently closed",
    "notable members",
    "user does not exist",
    "user doesn't exist",
    "account does not exist",
    "account doesn't exist",
    "this account doesn't exist",
    "profile does not exist",
    "profile doesn't exist",
    "profile not found",
    "user not found",
    "member not found",
    "page not found",
    "404 not found",
    "404 - not found",
    "error 404",
    "nobody on reddit goes by that name",
    "couldn't find this account",
    "could not find user",
    "no such user",
    "there is no user with that name",
    "the requested member could not be found",
    ">not found<",
    '"notfound":true',
    '"statuscode":404',
)


def detect_universal_soft_404(html_content: str, username: str = "") -> tuple[bool, str]:
    """Detect universal soft-404, dead-site shutdown notices, and SPA not-found pages."""
    if not html_content or not isinstance(html_content, str):
        return False, ""
    snippet = html_content[:80000]
    low = snippet.lower()
    for phrase in UNIVERSAL_SOFT_404_PHRASES:
        if phrase in low:
            return True, f"Soft-404 / unavailable page phrase matched: '{phrase}'"

    # Check page <title> for explicit 404 / error / directory / undefined-SPA titles
    t_match = TITLE_PATTERN.search(snippet)
    if t_match:
        ptitle = html.unescape(t_match.group(1).strip()).lower()
        if ptitle.startswith("undefined") or any(
            bad in ptitle
            for bad in (
                "404",
                "not found",
                "whoops",
                "page doesn't exist",
                "notable members",
                "ha chiuso",
                "shut down",
                "suspended",
            )
        ):
            return True, f"Soft-404 page title: '{ptitle[:80]}'"

    # For HTML pages (never JSON APIs), verify either the username (or its alphanumeric form)
    # OR concrete profile metadata (og:title, data-user-id, etc.) is present so generic
    # catch-all SPA shells don't produce false positives while real display-name profiles pass.
    stripped_low = low.lstrip()
    is_json_body = stripped_low.startswith(("{", "["))
    if not is_json_body and username and len(username) >= 3 and username.lower() not in low:
        compact_user = re.sub(r"[^a-z0-9]", "", username.lower())
        compact_body = re.sub(r"[^a-z0-9]", "", low[:12000])
        has_compact_match = len(compact_user) >= 3 and compact_user in compact_body
        has_profile_signals = (
            "data-user-id=" in low
            or 'property="profile:username"' in low
            or 'content="profile"' in low
        )
        if not has_compact_match and not has_profile_signals:
            return (
                True,
                f"Target username '{username}' does not appear anywhere in HTTP 200 HTML response",
            )

    return False, ""


def is_captcha_or_bot_challenge(html_content: str, status_code: int = 200) -> tuple[bool, str]:
    """Detect if the response content is a bot protection challenge or CAPTCHA page."""
    if not html_content or not isinstance(html_content, str):
        return False, ""

    snippet = html_content[:60000].lower()

    # High-confidence pattern search
    for indicator, label in CAPTCHA_INDICATORS:
        if indicator in snippet:
            return True, f"{label} detected"

    # Status 403 / 503 with challenge keywords
    if status_code in (403, 429, 503):
        if any(
            w in snippet for w in ["captcha", "robot", "bot detection", "access denied", "blocked"]
        ):
            return True, "Anti-bot challenge response"

    return False, ""


def is_generic_landing_or_login(
    html_content: str, url: str = "", username: str = ""
) -> tuple[bool, str]:
    """Detect whether a response represents a generic directory, homepage, or login redirect."""
    clean_url = (url or "").lower().split("?")[0].rstrip("/")
    parsed = urllib.parse.urlsplit(clean_url)
    path = parsed.path.rstrip("/")

    # 1. URL Path checks for generic pages
    generic_paths = {
        "/users",
        "/user",
        "/members",
        "/member",
        "/profiles",
        "/profile",
        "/home",
        "/login",
        "/signin",
        "/signup",
        "/register",
        "/auth",
        "/explore",
        "/search",
        "/feed",
        "/index",
        "/community",
        "/404",
    }
    if path in ("", "/"):
        # If the username is part of the subdomain (e.g. alice.bandcamp.com, user.substack.com),
        # then '/' is the user's profile root, NOT a generic landing page!
        if not (username and username.lower() in parsed.netloc.lower()):
            return True, f"Generic platform directory or homepage path: '{path or '/'}'"
    elif path in generic_paths:
        return True, f"Generic platform directory or homepage path: '{path}'"

    if any(
        seg in path
        for seg in ["/login", "/signin", "/auth/login", "/session/new", "/accounts/login"]
    ):
        return True, "Redirected to authentication/login page"

    if not html_content or not isinstance(html_content, str):
        return False, ""

    snippet = html_content[:40000]

    # 2. Page title checks
    title_match = TITLE_PATTERN.search(snippet)
    if title_match:
        page_title = html.unescape(title_match.group(1).strip()).lower()
        if page_title in [
            "login",
            "sign in",
            "log in",
            "create account",
            "sign up",
            "home",
            "welcome",
            "client challenge",
            "security verification",
            "just a moment...",
            "just a moment",
            "attention required!",
            "access denied",
            "user not found",
            "profile not found",
            "not found",
        ]:
            return True, f"Generic or challenge page title: '{page_title}'"
        if any(
            k in page_title
            for k in [
                "client challenge",
                "security verification",
                "just a moment",
                "attention required",
                "user not found",
                "profile not found",
                "making sure you're not a bot",
                "verify you are human",
                "checking your browser",
                "закрылся навсегда",
            ]
        ):
            return True, f"Bot challenge or unavailable page title: '{page_title}'"
        if (
            username
            and username.lower() not in page_title
            and any(k in page_title for k in ["login to", "sign in to", "page not found", "404"])
        ):
            return True, f"Generic unauthenticated title: '{page_title}'"

    # 3. Canonical URL divergence
    canon_match = CANONICAL_PATTERN.search(snippet)
    if canon_match:
        canon_url = canon_match.group(1).strip().lower().rstrip("/")
        canon_path = urllib.parse.urlsplit(canon_url).path.rstrip("/")
        if canon_path in generic_paths:
            return True, f"Canonical tag points to generic directory: '{canon_path or '/'}'"

    return False, ""


def is_platform_boilerplate_bio(bio: str, platform_name: str = "") -> bool:
    """Check if an extracted biography text is actually generic platform marketing boilerplate."""
    if not bio or not isinstance(bio, str):
        return True

    text = bio.strip().lower()
    if len(text) < 4:
        return True

    # Check against known boilerplate phrases
    for phrase in PLATFORM_BOILERPLATE_PHRASES:
        if phrase in text:
            return True

    # Check if the bio is just repeating the platform's generic name + directory
    if (
        platform_name
        and text.startswith(f"{platform_name.lower()} is")
        and ("community" in text or "platform" in text)
    ):
        return True

    return False


def extract_html_metadata(html_content: str, base_url: str = "") -> dict[str, Any]:
    """Parse public HTML markup and extract structured profile attributes with false-positive filtering."""
    if not html_content or not isinstance(html_content, str):
        return {}

    # Truncate parsing to first 120KB for high speed and bounded performance
    snippet = html_content[:120000]

    raw_meta: dict[str, str] = {}

    # Extract all <meta> tags matching property/content
    for match in OG_PATTERN.finditer(snippet):
        prop, content = match.group(1).lower(), match.group(2)
        raw_meta[prop] = html.unescape(content.strip())

    for match in OG_PATTERN_ALT.finditer(snippet):
        content, prop = match.group(1), match.group(2).lower()
        if prop not in raw_meta:
            raw_meta[prop] = html.unescape(content.strip())

    # Extract page <title>
    page_title = None
    title_match = TITLE_PATTERN.search(snippet)
    if title_match:
        page_title = html.unescape(title_match.group(1).strip())

    # Extract canonical link
    canonical_url = None
    canon_match = CANONICAL_PATTERN.search(snippet)
    if canon_match:
        canonical_url = canon_match.group(1).strip()

    # Extract JSON-LD Person, ProfilePage, or Organization
    json_ld_data: dict[str, Any] = {}
    for j_match in JSON_LD_PATTERN.finditer(snippet):
        try:
            parsed = json.loads(j_match.group(1).strip())
            candidates: list[dict[str, Any]] = []
            if isinstance(parsed, dict):
                if isinstance(parsed.get("@graph"), list):
                    candidates.extend(x for x in parsed["@graph"] if isinstance(x, dict))
                candidates.append(parsed)
            elif isinstance(parsed, list):
                candidates.extend(x for x in parsed if isinstance(x, dict))
            for item in candidates:
                t = str(item.get("@type", "")).lower()
                if "profilepage" in t and isinstance(item.get("mainEntity"), dict):
                    json_ld_data = item["mainEntity"]
                    break
                if "person" in t or "profile" in t or "organization" in t:
                    json_ld_data = item
                    break
            if json_ld_data:
                break
        except Exception:
            continue

    # Resolve Display Name
    display_name = (
        json_ld_data.get("name")
        or raw_meta.get("og:title")
        or raw_meta.get("twitter:title")
        or page_title
    )
    if isinstance(display_name, list):
        display_name = str(display_name[0]) if display_name else None
    if display_name and (" - " in display_name or " | " in display_name):
        # Strip trailing platform branding like "Jane Doe - Medium" or "John (@john) | X"
        display_name = display_name.split(" - ")[0].split(" | ")[0].strip()

    # Resolve Platform / Site Name
    site_name = raw_meta.get("og:site_name")

    # Resolve Bio / Description
    bio = (
        json_ld_data.get("description")
        or raw_meta.get("og:description")
        or raw_meta.get("twitter:description")
        or raw_meta.get("description")
    )
    if isinstance(bio, list):
        bio = str(bio[0]) if bio else None
    if bio and is_platform_boilerplate_bio(str(bio), platform_name=site_name or ""):
        bio = None

    # Resolve Avatar / Image URL
    avatar_url = (
        json_ld_data.get("image")
        or raw_meta.get("og:image")
        or raw_meta.get("twitter:image")
        or raw_meta.get("og:image:secure_url")
    )
    if isinstance(avatar_url, dict):
        avatar_url = avatar_url.get("url") or avatar_url.get("contentUrl")
    elif isinstance(avatar_url, list) and avatar_url:
        first_img = avatar_url[0]
        avatar_url = first_img.get("url") if isinstance(first_img, dict) else str(first_img)

    # Filter out generic placeholder/site logo images
    if isinstance(avatar_url, str):
        low_img = avatar_url.lower()
        if any(
            bad in low_img
            for bad in (
                "default-avatar",
                "default_avatar",
                "fb_icon",
                "og-default",
                "site-logo",
                "brand-logo",
                "placeholder-avatar",
            )
        ):
            avatar_url = None

    # Fallback: extract explicit profile/avatar <img> from HTML body when og:image is absent
    if not avatar_url:
        av_m = re.search(
            r'<img[^>]+(?:class|id|alt)=["\'][^"\']*(?:avatar|profile[-_ ]?pic|user[-_ ]?photo|user[-_ ]?image)[^"\']*["\'][^>]+src=["\']([^"\']+)["\']'
            r'|<img[^>]+src=["\']([^"\']+)["\'][^>]+(?:class|id|alt)=["\'][^"\']*(?:avatar|profile[-_ ]?pic|user[-_ ]?photo|user[-_ ]?image)[^"\']*["\']',
            snippet,
            re.IGNORECASE,
        )
        if av_m:
            cand = (av_m.group(1) or av_m.group(2) or "").strip()
            if cand and not cand.startswith("data:") and not cand.lower().endswith(".svg"):
                avatar_url = cand

    # If avatar is relative, resolve with base_url
    if (
        isinstance(avatar_url, str)
        and avatar_url
        and base_url
        and not avatar_url.startswith(("http://", "https://", "//"))
    ):
        avatar_url = urllib.parse.urljoin(base_url, avatar_url)
    elif isinstance(avatar_url, str) and avatar_url.startswith("//"):
        avatar_url = f"https:{avatar_url}"

    # Resolve Profile URL
    profile_url = (
        canonical_url
        or raw_meta.get("og:url")
        or (json_ld_data.get("url") if isinstance(json_ld_data.get("url"), str) else None)
        or base_url
    )

    # Extract rich optional fields from JSON-LD
    location = None
    addr = json_ld_data.get("address") or json_ld_data.get("homeLocation")
    if isinstance(addr, str):
        location = addr.strip()
    elif isinstance(addr, dict):
        loc_parts = [
            str(addr.get(k) or "").strip()
            for k in ("addressLocality", "addressRegion", "addressCountry", "name")
            if addr.get(k)
        ]
        if loc_parts:
            location = ", ".join(dict.fromkeys(loc_parts))

    company = None
    works_for = json_ld_data.get("worksFor") or json_ld_data.get("affiliation")
    if isinstance(works_for, str):
        company = works_for.strip()
    elif isinstance(works_for, dict) and works_for.get("name"):
        company = str(works_for.get("name")).strip()

    job_title = (
        str(json_ld_data.get("jobTitle")).strip()
        if isinstance(json_ld_data.get("jobTitle"), str)
        else None
    )

    same_as = json_ld_data.get("sameAs")
    linked_socials: list[str] = []
    if isinstance(same_as, str) and same_as.startswith(("http://", "https://")):
        linked_socials = [same_as]
    elif isinstance(same_as, list):
        linked_socials = [
            str(u).strip()
            for u in same_as[:10]
            if isinstance(u, str) and u.strip().startswith(("http://", "https://"))
        ]

    # Extract numeric social/developer metrics from JSON-LD interactionStatistic or meta descriptions
    def _parse_compact_int(num_raw: str, suffix: str) -> int | None:
        try:
            base = float(num_raw.replace(",", ""))
            s = suffix.lower()
            if s == "k":
                return int(base * 1000)
            if s == "m":
                return int(base * 1_000_000)
            if s == "b":
                return int(base * 1_000_000_000)
            return int(base)
        except Exception:
            return None

    followers_val: int | None = None
    following_val: int | None = None
    repos_val: int | None = None
    activity_val: int | None = None
    joined_val: str | None = None

    istats = json_ld_data.get("interactionStatistic")
    if isinstance(istats, dict):
        istats = [istats]
    if isinstance(istats, list):
        for st in istats:
            if not isinstance(st, dict):
                continue
            itype = str(st.get("interactionType") or st.get("name") or "").lower()
            cnt = st.get("userInteractionCount")
            if isinstance(cnt, (int, float)):
                if "follow" in itype and "following" not in itype:
                    followers_val = int(cnt)
                elif "following" in itype or "friend" in itype:
                    following_val = int(cnt)
                elif "like" in itype or "write" in itype or "post" in itype:
                    activity_val = int(cnt)

    meta_blob = " ".join(
        x
        for x in (
            str(bio or ""),
            raw_meta.get("og:description") or "",
            raw_meta.get("twitter:description") or "",
            raw_meta.get("description") or "",
        )
        if x
    )
    if meta_blob:
        if followers_val is None:
            m_f = re.search(r"(\d[\d,.]*)\s*([kmb])?\s+followers?\b", meta_blob, re.IGNORECASE)
            if m_f:
                followers_val = _parse_compact_int(m_f.group(1), m_f.group(2) or "")
        if following_val is None:
            m_fg = re.search(r"(\d[\d,.]*)\s*([kmb])?\s+following\b", meta_blob, re.IGNORECASE)
            if m_fg:
                following_val = _parse_compact_int(m_fg.group(1), m_fg.group(2) or "")
        if repos_val is None:
            m_rp = re.search(
                r"(\d[\d,.]*)\s*([kmb])?\s+(?:public\s+)?repositor(?:y|ies)\b",
                meta_blob,
                re.IGNORECASE,
            )
            if m_rp:
                repos_val = _parse_compact_int(m_rp.group(1), m_rp.group(2) or "")
        if activity_val is None:
            m_act = re.search(
                r"(\d[\d,.]*)\s*([kmb])?\s+(?:posts?|tweets?|likes?|karma|reputation|edits?|tracks?|videos?)\b",
                meta_blob,
                re.IGNORECASE,
            )
            if m_act:
                activity_val = _parse_compact_int(m_act.group(1), m_act.group(2) or "")
        m_join = re.search(
            r"(?:joined|member since|since)\s+([A-Z][a-z]{2,8}\s+\d{4}|\d{4}-\d{2}-\d{2}|\d{4})",
            meta_blob,
            re.IGNORECASE,
        )
        if m_join:
            joined_val = m_join.group(1).strip()

    # Filter out empty or placeholder data
    extracted: dict[str, Any] = {}
    if (
        isinstance(display_name, str)
        and display_name
        and display_name.lower() not in ("undefined", "null", "none")
        and len(display_name) <= 120
    ):
        extracted["display_name"] = display_name
    if isinstance(bio, str) and len(bio) > 3:
        extracted["bio"] = bio[:500]
    if isinstance(avatar_url, str) and ("http://" in avatar_url or "https://" in avatar_url):
        extracted["avatar_url"] = avatar_url
    if isinstance(profile_url, str) and ("http://" in profile_url or "https://" in profile_url):
        extracted["profile_url"] = profile_url
    if site_name:
        extracted["site_name"] = site_name[:60]
    if location:
        extracted["location"] = location[:120]
    if company:
        extracted["company"] = company[:120]
    if job_title:
        extracted["job_title"] = job_title[:120]
    if linked_socials:
        extracted["linked_socials"] = linked_socials
    if followers_val is not None:
        extracted["followers"] = followers_val
    if following_val is not None:
        extracted["following"] = following_val
    if repos_val is not None:
        extracted["public_repos"] = repos_val
    if activity_val is not None:
        extracted["activity_score"] = activity_val
    if joined_val:
        extracted["created_at"] = joined_val

    return extracted


def extract_json_profile_metadata(
    payload: Any, fallback_url: str = "", username: str = ""
) -> dict[str, Any]:
    """Extract normalized profile fields (name, bio, avatar, stats, links) from any public JSON API response."""
    obj: dict[str, Any] | None = None
    if isinstance(payload, dict):
        # Unwrap common nested containers: {data: {...}}, {user: {...}}, {profile: {...}}
        for wrapper_key in ("data", "user", "profile", "account", "result"):
            inner = payload.get(wrapper_key)
            if isinstance(inner, dict) and len(inner) >= 2:
                obj = inner
                break
            if isinstance(inner, list) and inner and isinstance(inner[0], dict):
                obj = inner[0]
                break
        if obj is None:
            obj = payload
    elif isinstance(payload, list) and payload and isinstance(payload[0], dict):
        obj = payload[0]

    if not isinstance(obj, dict):
        return {"username": username, "profile_url": fallback_url} if fallback_url else {}

    def _first_str(*keys: str) -> str | None:
        for k in keys:
            val = obj.get(k)
            if isinstance(val, str) and val.strip():
                return val.strip()
        return None

    def _first_int(*keys: str) -> int | None:
        for k in keys:
            val = obj.get(k)
            if isinstance(val, bool):
                continue
            if isinstance(val, int):
                return val
            if isinstance(val, float):
                return int(val)
        return None

    display_name = _first_str(
        "name",
        "display_name",
        "displayName",
        "full_name",
        "fullName",
        "real_name",
        "realname",
        "nickname",
        "title",
        "login",
        "username",
    )
    bio = _first_str(
        "bio",
        "description",
        "about",
        "about_me",
        "tagline",
        "summary",
        "headline",
        "status",
    )
    avatar_url = _first_str(
        "avatar_url",
        "avatar",
        "avatarUrl",
        "profile_image_url",
        "profile_image",
        "picture",
        "photo",
        "icon_img",
        "image_url",
        "image",
    )
    # Prefer human web profile URL over raw API endpoint URL
    human_url = _first_str(
        "html_url",
        "web_url",
        "profile_url",
        "profileUrl",
        "siteUrl",
        "weblink",
        "permalink",
    )
    if not human_url:
        raw_u = _first_str("url")
        if raw_u and raw_u.startswith(("http://", "https://")) and "api." not in raw_u.lower():
            human_url = raw_u
    profile_url = human_url or fallback_url

    location = _first_str("location", "country", "city", "region")
    company = _first_str("company", "organization", "org", "clan", "affiliation")
    website = _first_str("blog", "website", "website_url", "homepage", "external_url")
    if website and not website.startswith(("http://", "https://")) and "." in website:
        website = f"https://{website}"
    public_email = _first_str("email", "public_email")
    created_at = _first_str(
        "created_at",
        "created",
        "joined",
        "joined_at",
        "registration",
        "signup",
        "date_joined",
    )
    account_id = obj.get("id") or obj.get("user_id") or obj.get("uid") or obj.get("uuid")

    followers = _first_int("followers", "followers_count", "follower_count")
    following = _first_int("following", "following_count")
    public_repos = _first_int("public_repos", "repos_count", "repositories")
    posts_count = _first_int("public_gists", "posts", "editcount", "karma", "reputation", "honor")
    verified = obj.get("verified") or obj.get("is_verified") or obj.get("hasVerifiedBadge")

    linked_socials: dict[str, str] = {}
    tw = _first_str("twitter_username", "twitter")
    if tw:
        linked_socials["twitter"] = (
            tw if tw.startswith(("http://", "https://")) else f"https://x.com/{tw.lstrip('@')}"
        )
    gh = _first_str("github_username", "github")
    if gh:
        linked_socials["github"] = (
            gh if gh.startswith(("http://", "https://")) else f"https://github.com/{gh.lstrip('@')}"
        )

    extracted: dict[str, Any] = {
        "username": _first_str("login", "username", "handle") or username,
        "profile_url": profile_url,
    }
    if display_name:
        extracted["display_name"] = display_name[:120]
    if bio and not is_platform_boilerplate_bio(bio):
        extracted["bio"] = bio[:500]
    if avatar_url and avatar_url.startswith(("http://", "https://")):
        extracted["avatar_url"] = avatar_url
    if location:
        extracted["location"] = location[:120]
    if company:
        extracted["company"] = company[:120]
    if website:
        extracted["website"] = website[:240]
    if public_email and "@" in public_email:
        extracted["email"] = public_email[:160]
    if created_at:
        extracted["created_at"] = created_at[:40]
    if account_id is not None and str(account_id).strip():
        extracted["account_id"] = account_id
    if followers is not None:
        extracted["followers"] = followers
    if following is not None:
        extracted["following"] = following
    if public_repos is not None:
        extracted["public_repos"] = public_repos
    if posts_count is not None:
        extracted["activity_score"] = posts_count
    if isinstance(verified, bool) and verified:
        extracted["verified"] = True
    if linked_socials:
        extracted["linked_socials"] = linked_socials

    return extracted
