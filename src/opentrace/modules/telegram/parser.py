"""Public Telegram identifier normalizer and t.me / t.me/s HTML parser (TeleGraphite & tme-s)."""

from __future__ import annotations

import html
import re
import urllib.parse
from datetime import UTC, datetime
from typing import Any

from opentrace.core.evidence import compute_evidence_hash
from opentrace.modules.telegram.models import (
    TelegramChannelInfo,
    TelegramIdentifierKind,
    TelegramPost,
    TelegramUserProfile,
    TelegramVisibility,
)

_USERNAME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9_]{3,31}$")
_NUMERIC_ID_RE = re.compile(r"^-?\d{5,20}$")
_URL_RE = re.compile(r"https?://[^\s<>\"']+")
_HASHTAG_RE = re.compile(r"(?<!\w)#([A-Za-z0-9_\u0600-\u06FF]+)")
_TME_LINK_RE = re.compile(r"(?:https?://)?(?:t\.me|telegram\.me)/(?:s/)?([a-zA-Z0-9_]{4,32})")
_HTML_TAG_RE = re.compile(r"<[^>]+>")


def normalize_telegram_input(raw: str) -> tuple[str, TelegramIdentifierKind]:
    """Normalize @username, t.me URL, or numeric Telegram ID into (normalized, kind)."""
    clean = raw.strip()
    if not clean:
        return "", TelegramIdentifierKind.unknown

    if clean.startswith("@"):
        candidate = clean[1:].strip()
        if _USERNAME_RE.match(candidate):
            return candidate.lower(), TelegramIdentifierKind.username
        return candidate, TelegramIdentifierKind.unknown

    if _NUMERIC_ID_RE.match(clean):
        return clean, TelegramIdentifierKind.numeric_id

    if "t.me/" in clean.lower() or "telegram.me/" in clean.lower():
        if not clean.startswith(("http://", "https://")):
            clean = f"https://{clean}"
        parsed = urllib.parse.urlsplit(clean)
        parts = [p for p in parsed.path.split("/") if p]
        if parts and parts[0].lower() == "s" and len(parts) >= 2:
            handle = parts[1]
        elif parts:
            handle = parts[0]
        else:
            return clean, TelegramIdentifierKind.unknown
        if _USERNAME_RE.match(handle):
            return handle.lower(), TelegramIdentifierKind.channel_url
        return handle, TelegramIdentifierKind.unknown

    if _USERNAME_RE.match(clean):
        return clean.lower(), TelegramIdentifierKind.username

    return clean, TelegramIdentifierKind.unknown


def _clean_html_text(fragment: str) -> str:
    text = re.sub(r"<br\s*/?>", "\n", fragment, flags=re.IGNORECASE)
    text = _HTML_TAG_RE.sub("", text)
    return html.unescape(text).strip()


def _parse_human_count(raw: str) -> int | None:
    s = raw.strip().upper().replace(",", "").replace(" ", "")
    try:
        if s.endswith("K"):
            return int(float(s[:-1]) * 1_000)
        if s.endswith("M"):
            return int(float(s[:-1]) * 1_000_000)
        digits = re.sub(r"[^\d]", "", s)
        return int(digits) if digits else None
    except ValueError:
        return None


def parse_public_profile_html(
    html_text: str, username: str, source_url: str
) -> TelegramUserProfile | None:
    """Parse public t.me/<username> preview HTML (silvertgosint / public web preview)."""
    title_match = re.search(r'<div class="tgme_page_title"[^>]*>(.*?)</div>', html_text, re.DOTALL)
    if not title_match:
        return None

    display_name = _clean_html_text(title_match.group(1))
    if not display_name:
        return None

    desc_match = re.search(
        r'<div class="tgme_page_description"[^>]*>(.*?)</div>', html_text, re.DOTALL
    )
    bio = _clean_html_text(desc_match.group(1)) if desc_match else None
    if bio and ("you can contact @" in bio.lower() or "if you have telegram" in bio.lower()):
        # Generic Telegram placeholder text when user has no bio
        bio = None

    avatar_match = re.search(r'<img class="tgme_page_photo_image"[^>]*src="([^"]+)"', html_text)
    avatar_url = html.unescape(avatar_match.group(1)) if avatar_match else None

    extra_match = re.search(r'<div class="tgme_page_extra"[^>]*>(.*?)</div>', html_text, re.DOTALL)
    extra_text = _clean_html_text(extra_match.group(1)) if extra_match else ""
    is_channel = "subscriber" in extra_text.lower() or "member" in extra_text.lower()
    is_bot = (
        username.lower().endswith("bot")
        or "bot" in (bio or "").lower()
        or "send message to bot" in html_text.lower()
    )

    exposed_links = sorted(set(_URL_RE.findall(bio))) if bio else []
    published_channels = (
        sorted({m.lower() for m in _TME_LINK_RE.findall(bio) if m.lower() != username.lower()})
        if bio
        else []
    )

    return TelegramUserProfile(
        entity_id=f"tg:user:{username.lower()}",
        username=username.lower(),
        display_name=display_name,
        bio=bio,
        avatar_url=avatar_url,
        profile_url=source_url,
        is_bot=is_bot,
        is_channel=is_channel,
        exposed_links=exposed_links,
        published_channels=published_channels,
        visibility=TelegramVisibility.public,
    )


def parse_public_channel_preview(
    html_text: str, channel_username: str, max_posts: int = 50
) -> tuple[TelegramChannelInfo, list[TelegramPost]]:
    """Parse public t.me/s/<channel> HTML preview (TeleGraphite & tme-s compatible)."""
    clean_chan = channel_username.lower()
    preview_url = f"https://t.me/s/{clean_chan}"
    channel_url = f"https://t.me/{clean_chan}"

    title_m = re.search(
        r'<div class="tgme_channel_info_header_title"[^>]*>(.*?)</div>',
        html_text,
        re.DOTALL,
    )
    desc_m = re.search(
        r'<div class="tgme_channel_info_description"[^>]*>(.*?)</div>',
        html_text,
        re.DOTALL,
    )
    subs_m = re.search(
        r'<div class="tgme_channel_info_counter"[^>]*>.*?<span class="counter_value"[^>]*>(.*?)</span>',
        html_text,
        re.DOTALL,
    )

    preview_available = bool(title_m or "tgme_widget_message" in html_text)
    channel = TelegramChannelInfo(
        entity_id=f"tg:channel:{clean_chan}",
        username=clean_chan,
        title=_clean_html_text(title_m.group(1)) if title_m else None,
        description=_clean_html_text(desc_m.group(1)) if desc_m else None,
        channel_url=channel_url,
        preview_url=preview_url,
        subscribers_count=_parse_human_count(subs_m.group(1)) if subs_m else None,
        preview_available=preview_available,
        visibility=TelegramVisibility.public
        if preview_available
        else TelegramVisibility.unavailable,
    )

    posts: list[TelegramPost] = []
    seen_ids: set[str] = set()
    blocks = html_text.split('data-post="')
    for blk in blocks[1:]:
        post_ref = blk.split('"', 1)[0]
        if "/" not in post_ref:
            continue
        post_id = post_ref.split("/", 1)[1]
        if post_id in seen_ids:
            continue
        seen_ids.add(post_id)

        msg_m = re.search(
            r'<div class="tgme_widget_message_text[^"]*"[^>]*>(.*?)</div>',
            blk,
            re.DOTALL,
        )
        text = _clean_html_text(msg_m.group(1)) if msg_m else ""
        # Respect deleted / unsupported / empty preview placeholders
        if "message was deleted" in blk.lower():
            continue

        time_m = re.search(r'<time[^>]*datetime="([^"]+)"', blk)
        published_at: datetime | None = None
        if time_m:
            try:
                published_at = datetime.fromisoformat(
                    time_m.group(1).replace("Z", "+00:00")
                ).astimezone(UTC)
            except ValueError:
                published_at = None

        views_m = re.search(r'<span class="tgme_widget_message_views"[^>]*>(.*?)</span>', blk)
        views = _parse_human_count(views_m.group(1)) if views_m else None

        reactions: dict[str, int] = {}
        for r_match in re.finditer(
            r'<span class="tgme_reaction[^"]*"[^>]*>.*?<i[^>]*>(.*?)</i>\s*<b>(.*?)</b>',
            blk,
            re.DOTALL,
        ):
            emoji = _clean_html_text(r_match.group(1))
            cnt = _parse_human_count(r_match.group(2))
            if emoji and cnt is not None:
                reactions[emoji] = cnt

        media_refs = sorted(
            set(
                re.findall(
                    r"background-image:url\('(https://[^']+)'\)",
                    blk,
                )
            )
        )
        links = sorted(set(_URL_RE.findall(text)))
        hashtags = sorted({h.lower() for h in _HASHTAG_RE.findall(text)})
        post_url = f"https://t.me/{clean_chan}/{post_id}"

        forward_m = re.search(
            r'class="tgme_widget_message_forwarded_from_name"[^>]*>(.*?)</a>',
            blk,
            re.DOTALL,
        )
        forwarded_from = _clean_html_text(forward_m.group(1)) if forward_m else None

        posts.append(
            TelegramPost(
                post_id=post_id,
                channel_username=clean_chan,
                post_url=post_url,
                text=text,
                published_at=published_at,
                views=views,
                reactions=reactions,
                links=links,
                hashtags=hashtags,
                media_refs=media_refs,
                forwarded_from=forwarded_from,
                visibility=TelegramVisibility.public,
                evidence_hash=compute_evidence_hash(post_url, 200, text[:120]),
            )
        )
        if len(posts) >= max_posts:
            break

    return channel, posts


def parse_fragment_username_html(html_text: str, username: str) -> dict[str, Any] | None:
    """Parse Fragment (fragment.com/username/<username>) status and TON valuation."""
    if not html_text:
        return None

    status_m = re.search(
        r'class="[^"]*tm-section-header-status[^"]*"[^>]*>(.*?)</span>',
        html_text,
        re.DOTALL | re.IGNORECASE,
    )
    if not status_m:
        return None

    status_text = _clean_html_text(status_m.group(1))
    if not status_text:
        return None

    ton_values: list[str] = []
    for m in re.finditer(
        r'class="[^"]*tm-value[^"]*icon-ton[^"]*"[^>]*>(.*?)</div>',
        html_text,
        re.DOTALL | re.IGNORECASE,
    ):
        val = _clean_html_text(m.group(1))
        if val:
            ton_values.append(val)

    return {
        "username": username,
        "status": status_text,
        "ton_price": ton_values[0] if ton_values else None,
        "url": f"https://fragment.com/username/{username}",
    }


def parse_lyzem_search_html(html_text: str, limit: int = 12) -> list[dict[str, str]]:
    """Parse public Telegram channel/group/bot hits from Lyzem search results."""
    if not html_text:
        return []

    results: list[dict[str, str]] = []
    seen: set[str] = set()
    for m in re.finditer(
        r'<a[^>]+href="(https://t\.me/([A-Za-z0-9_]{3,32}))"[^>]*>(.*?)</a>',
        html_text,
        re.DOTALL | re.IGNORECASE,
    ):
        url = m.group(1)
        handle = m.group(2)
        if handle.lower() == "lyzemcom" or handle.lower() in seen:
            continue
        seen.add(handle.lower())
        label = _clean_html_text(m.group(3)) or f"@{handle}"
        results.append(
            {
                "handle": handle,
                "label": label[:120],
                "url": url,
            }
        )
        if len(results) >= limit:
            break

    return results
