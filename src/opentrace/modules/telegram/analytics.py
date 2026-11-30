"""Evidence-based Telegram channel analytics and deduplication (tgspyder-inspired)."""

from __future__ import annotations

import hashlib
import re
import urllib.parse
from collections import Counter

from opentrace.modules.telegram.models import (
    TelegramAnalyticsSummary,
    TelegramPost,
)

_TME_CHAN_RE = re.compile(r"(?:https?://)?(?:t\.me|telegram\.me)/(?:s/)?([a-zA-Z0-9_]{4,32})")
_MENTION_RE = re.compile(r"(?<!\w)@([a-zA-Z][a-zA-Z0-9_]{3,31})")


def deduplicate_posts(posts: list[TelegramPost]) -> tuple[list[TelegramPost], int]:
    """Remove duplicate posts by (channel_username, post_id) and identical normalized text hash."""
    unique: list[TelegramPost] = []
    seen_ids: set[tuple[str, str]] = set()
    seen_hashes: set[str] = set()
    removed = 0

    for post in posts:
        pid_key = (post.channel_username.lower(), post.post_id)
        norm_text = re.sub(r"\s+", " ", post.text.strip().lower())
        text_hash = hashlib.sha256(norm_text.encode("utf-8")).hexdigest() if norm_text else ""

        if pid_key in seen_ids or (text_hash and text_hash in seen_hashes):
            removed += 1
            continue
        seen_ids.add(pid_key)
        if text_hash:
            seen_hashes.add(text_hash)
        unique.append(post)

    return unique, removed


def analyze_posts(posts: list[TelegramPost]) -> tuple[list[TelegramPost], TelegramAnalyticsSummary]:
    """Compute evidence-based posting frequency, hashtags, domains, and channel cross-refs."""
    unique_posts, removed_count = deduplicate_posts(posts)

    hashtag_counts: Counter[str] = Counter()
    domain_counts: Counter[str] = Counter()
    freq_by_day: Counter[str] = Counter()
    cross_refs: set[str] = set()
    all_urls: set[str] = set()
    all_mentions: set[str] = set()
    tg_urls: set[str] = set()

    for post in unique_posts:
        for h in post.hashtags:
            hashtag_counts[h] += 1
        for mention in _MENTION_RE.findall(post.text):
            if mention.lower() != post.channel_username.lower():
                all_mentions.add(mention.lower())
        for url in post.links:
            all_urls.add(url)
            host = str(urllib.parse.urlsplit(url).hostname or "").lower()
            if host:
                domain_counts[host] += 1
            if host in ("t.me", "telegram.me"):
                tg_urls.add(url)
                for m in _TME_CHAN_RE.findall(url):
                    if m.lower() != post.channel_username.lower():
                        cross_refs.add(m.lower())
        if post.published_at:
            day_key = post.published_at.strftime("%Y-%m-%d")
            freq_by_day[day_key] += 1

    summary = TelegramAnalyticsSummary(
        total_posts=len(posts),
        unique_posts=len(unique_posts),
        duplicate_posts_removed=removed_count,
        top_hashtags=[{"tag": k, "count": v} for k, v in hashtag_counts.most_common(15)],
        top_domains=[{"domain": k, "count": v} for k, v in domain_counts.most_common(15)],
        posting_frequency_per_day=dict(sorted(freq_by_day.items())),
        cross_referenced_channels=sorted(cross_refs),
        extracted_urls=sorted(all_urls),
        mentioned_usernames=sorted(all_mentions),
        telegram_channel_urls=sorted(tg_urls),
    )
    return unique_posts, summary
