"""Telegram Gift Network & Channel Cross-Reference Graph (Telephasma-inspired)."""

from __future__ import annotations

import re

from opentrace.modules.telegram.models import (
    TelegramChannelInfo,
    TelegramGiftEdge,
    TelegramPost,
    TelegramUserProfile,
)

_MENTION_RE = re.compile(r"(?<!\w)@([a-zA-Z][a-zA-Z0-9_]{3,31})")


def build_gift_and_channel_graph(
    user_profile: TelegramUserProfile | None,
    channels: list[TelegramChannelInfo],
    posts: list[TelegramPost],
    raw_gift_events: list[dict[str, str]] | None = None,
) -> list[TelegramGiftEdge]:
    """Build conservative, evidence-backed gift and channel relationship edges.

    Only records relationships explicitly exposed by public profile links,
    channel cross-references, or verified gift event metadata.
    """
    edges: list[TelegramGiftEdge] = []

    if user_profile:
        for ch in user_profile.published_channels:
            edges.append(
                TelegramGiftEdge(
                    source_id=user_profile.entity_id,
                    target_id=f"tg:channel:{ch.lower()}",
                    relation_type="PUBLISHED_CHANNEL_LINK",
                    confidence="high",
                    verification_status="observed",
                    provenance_url=user_profile.profile_url,
                )
            )

    seen_refs: set[tuple[str, str]] = set()
    for post in posts:
        src_id = f"tg:channel:{post.channel_username.lower()}"
        for link in post.links:
            if "t.me/" in link.lower():
                target_handle = link.rstrip("/").split("/")[-1].lower()
                if target_handle and target_handle != post.channel_username.lower():
                    pair = (src_id, f"tg:channel:{target_handle}")
                    if pair not in seen_refs:
                        seen_refs.add(pair)
                        edges.append(
                            TelegramGiftEdge(
                                source_id=pair[0],
                                target_id=pair[1],
                                relation_type="CHANNEL_CROSS_REFERENCE",
                                confidence="medium",
                                verification_status="observed",
                                provenance_url=post.post_url,
                            )
                        )
        for mention in _MENTION_RE.findall(post.text):
            m_user = mention.lower()
            if m_user != post.channel_username.lower():
                pair_m = (src_id, f"tg:user:{m_user}")
                if pair_m not in seen_refs:
                    seen_refs.add(pair_m)
                    edges.append(
                        TelegramGiftEdge(
                            source_id=pair_m[0],
                            target_id=pair_m[1],
                            relation_type="USER_MENTION_REFERENCE",
                            confidence="medium",
                            verification_status="observed",
                            provenance_url=post.post_url,
                        )
                    )

    if raw_gift_events:
        for ev in raw_gift_events:
            sender = ev.get("sender_id")
            recipient = ev.get("recipient_id")
            if sender and recipient:
                edges.append(
                    TelegramGiftEdge(
                        source_id=str(sender),
                        target_id=str(recipient),
                        relation_type="PUBLIC_GIFT_TRANSFER",
                        gift_label=ev.get("gift_name"),
                        confidence="high",
                        verification_status="observed",
                        provenance_url=ev.get("provenance_url", ""),
                    )
                )

    return edges
