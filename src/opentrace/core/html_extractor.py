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

    # Extract JSON-LD Person or Organization
    json_ld_data: dict[str, Any] = {}
    for j_match in JSON_LD_PATTERN.finditer(snippet):
        try:
            parsed = json.loads(j_match.group(1).strip())
            if isinstance(parsed, dict):
                t = str(parsed.get("@type", "")).lower()
                if "person" in t or "profile" in t or "organization" in t:
                    json_ld_data = parsed
                    break
            elif isinstance(parsed, list):
                for item in parsed:
                    if isinstance(item, dict) and "person" in str(item.get("@type", "")).lower():
                        json_ld_data = item
                        break
        except Exception:
            continue

    # Resolve Display Name
    display_name = (
        raw_meta.get("og:title")
        or raw_meta.get("twitter:title")
        or json_ld_data.get("name")
        or page_title
    )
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
    if bio and is_platform_boilerplate_bio(bio, platform_name=site_name or ""):
        bio = None

    # Resolve Avatar / Image URL
    avatar_url = (
        raw_meta.get("og:image")
        or raw_meta.get("twitter:image")
        or raw_meta.get("og:image:secure_url")
        or json_ld_data.get("image")
    )
    if isinstance(avatar_url, dict):
        avatar_url = avatar_url.get("url")

    # If avatar is relative, resolve with base_url
    if avatar_url and base_url and not avatar_url.startswith(("http://", "https://", "//")):
        avatar_url = urllib.parse.urljoin(base_url, avatar_url)
    elif avatar_url and avatar_url.startswith("//"):
        avatar_url = f"https:{avatar_url}"

    # Resolve Profile URL
    profile_url = (
        canonical_url
        or raw_meta.get("og:url")
        or (json_ld_data.get("url") if isinstance(json_ld_data.get("url"), str) else None)
        or base_url
    )

    # Filter out empty or placeholder data
    extracted: dict[str, Any] = {}
    if display_name and len(display_name) <= 120:
        extracted["display_name"] = display_name
    if bio and len(bio) > 3:
        extracted["bio"] = bio[:500]
    if avatar_url and ("http://" in avatar_url or "https://" in avatar_url):
        extracted["avatar_url"] = avatar_url
    if profile_url and ("http://" in profile_url or "https://" in profile_url):
        extracted["profile_url"] = profile_url
    if site_name:
        extracted["site_name"] = site_name[:60]

    return extracted
