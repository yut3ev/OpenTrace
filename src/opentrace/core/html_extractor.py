"""High-performance HTML metadata, OpenGraph, Twitter Card, and JSON-LD profile extractor."""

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


def extract_html_metadata(html_content: str, base_url: str = "") -> dict[str, Any]:
    """Parse public HTML markup and extract structured profile attributes."""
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
    if display_name and " - " in display_name:
        # Strip trailing platform branding like "Jane Doe - Medium" or "John (@john) / X"
        display_name = display_name.split(" - ")[0].split(" | ")[0].strip()

    # Resolve Bio / Description
    bio = (
        raw_meta.get("og:description")
        or raw_meta.get("twitter:description")
        or raw_meta.get("description")
        or json_ld_data.get("description")
    )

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

    # Resolve Platform / Site Name
    site_name = raw_meta.get("og:site_name")

    # Filter out empty or placeholder data
    extracted: dict[str, Any] = {}
    if display_name:
        extracted["display_name"] = display_name[:120]
    if bio and len(bio) > 3:
        extracted["bio"] = bio[:500]
    if avatar_url and ("http://" in avatar_url or "https://" in avatar_url):
        extracted["avatar_url"] = avatar_url
    if profile_url and ("http://" in profile_url or "https://" in profile_url):
        extracted["profile_url"] = profile_url
    if site_name:
        extracted["site_name"] = site_name[:60]

    return extracted
