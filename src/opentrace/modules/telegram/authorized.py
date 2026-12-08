"""Authorized Telegram Bot API / scoped collection gate with secret redaction and audit logs."""

from __future__ import annotations

import os
import re
from datetime import UTC, datetime
from typing import Any

import httpx

from opentrace.core.ssrf import create_safe_client, validate_safe_url_async
from opentrace.modules.telegram.models import (
    TelegramChannelInfo,
    TelegramSearchRequest,
    TelegramVisibility,
)

_SECRET_PATTERNS = [
    re.compile(r"\b\d{8,12}:[A-Za-z0-9_-]{30,50}\b"),  # Telegram Bot Token
    re.compile(r"(?i)(api_hash|session|string_session|token|password)\s*[:=]\s*\S+"),
]


def redact_telegram_secrets(text: str) -> str:
    """Redact bot tokens, API hashes, session strings, and passwords from text/logs."""
    out = text
    for pat in _SECRET_PATTERNS:
        out = pat.sub("[REDACTED_TELEGRAM_CREDENTIAL]", out)
    return out


def validate_authorized_scope(
    req: TelegramSearchRequest, normalized_target: str
) -> tuple[bool, str | None, dict[str, Any]]:
    """Enforce explicit authorization scope before any authenticated Telegram collection."""
    audit = {
        "timestamp": datetime.now(UTC).isoformat(),
        "action": "telegram_authorized_scope_check",
        "target": normalized_target,
        "approved": False,
    }
    if not req.authorized_scope_approved:
        return (
            False,
            "Authorized collection blocked: explicit 'authorized_scope_approved=True' is required.",
            audit,
        )
    if not req.allowed_chat_ids:
        return (
            False,
            "Authorized collection blocked: 'allowed_chat_ids' scope list cannot be empty.",
            audit,
        )
    normalized_allowed = {c.lstrip("@").lower() for c in req.allowed_chat_ids}
    if normalized_target.lstrip("@").lower() not in normalized_allowed:
        return (
            False,
            f"Target '{normalized_target}' is outside the approved 'allowed_chat_ids' scope.",
            audit,
        )
    audit["approved"] = True
    audit["reason"] = req.authorization_reason or "Explicit operator scope"
    return True, None, audit


async def fetch_via_bot_api(
    chat_identifier: str,
    timeout: float = 8.0,
) -> tuple[TelegramChannelInfo | None, str]:
    """Optional Telegram Bot API getChat lookup when TELEGRAM_BOT_TOKEN is configured."""
    bot_token = os.getenv("TELEGRAM_BOT_TOKEN")
    if not bot_token:
        return None, "requires_api_key"

    chat_param = chat_identifier if chat_identifier.startswith("-") else f"@{chat_identifier}"
    url = f"https://api.telegram.org/bot{bot_token}/getChat?chat_id={chat_param}"
    try:
        await validate_safe_url_async(url)
        async with create_safe_client(timeout=httpx.Timeout(timeout, connect=4.0)) as client:
            res = await client.get(url)
        if res.status_code == 429:
            return None, "rate_limited"
        if res.status_code == 200:
            payload = res.json()
            if payload.get("ok") and isinstance(payload.get("result"), dict):
                r = payload["result"]
                uname = str(r.get("username") or chat_identifier).lower()
                return (
                    TelegramChannelInfo(
                        entity_id=f"tg:chat:{r.get('id', uname)}",
                        username=uname,
                        title=r.get("title") or r.get("first_name"),
                        description=r.get("description") or r.get("bio"),
                        channel_url=f"https://t.me/{uname}",
                        preview_url=f"https://t.me/s/{uname}",
                        preview_available=True,
                        visibility=TelegramVisibility.authorized,
                    ),
                    "succeeded",
                )
        return None, "unavailable"
    except Exception:
        return None, "error"
