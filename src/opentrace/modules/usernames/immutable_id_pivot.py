"""Immutable User-ID Pivot: Extract permanent numeric/DID IDs & resolve renamed accounts."""

from __future__ import annotations

import asyncio
import os
import re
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
from opentrace.core.evidence import compute_evidence_hash
from opentrace.core.ssrf import create_safe_client, validate_safe_url_async
from opentrace.modules.base import ModuleMetadata, OSINTModule

_STEAM_ID64_RE = re.compile(r"<steamID64>(\d{15,20})</steamID64>")
_STEAM_NAME_RE = re.compile(r"<steamID><!\[CDATA\[(.*?)\]\]></steamID>", re.DOTALL)
_STEAM_CUSTOM_URL_RE = re.compile(r"<customURL><!\[CDATA\[(.*?)\]\]></customURL>", re.DOTALL)


async def resolve_immutable_user_id(
    platform: str,
    user_id: str,
    *,
    previous_handle: str | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> dict[str, Any]:
    """Resolve an immutable platform ID (GitHub/GitLab/Reddit/Bluesky DID/Mastodon/Steam/Telegram) to its current handle."""
    plat = platform.strip().lower()
    uid = user_id.strip()
    if not plat or not uid:
        return {"status": "error", "error": "platform and user_id are required"}

    client_kwargs: dict[str, Any] = {
        "timeout": httpx.Timeout(7.0, connect=3.5),
        "follow_redirects": True,
        "headers": {"User-Agent": "OpenTrace-OSINT/1.0", "Accept": "application/json"},
    }
    if transport is not None:
        client_kwargs["transport"] = transport

    current_handle: str | None = None
    display_name: str | None = None
    profile_url: str | None = None
    avatar_url: str | None = None
    lookup_url = ""

    try:
        async with create_safe_client(**client_kwargs) as client:
            if plat == "github":
                lookup_url = f"https://api.github.com/user/{quote(uid)}"
                await validate_safe_url_async(lookup_url)
                resp = await client.get(lookup_url)
                if resp.status_code == 200:
                    d = resp.json()
                    if isinstance(d, dict) and d.get("login"):
                        current_handle = str(d["login"])
                        display_name = d.get("name")
                        profile_url = d.get("html_url") or f"https://github.com/{current_handle}"
                        avatar_url = d.get("avatar_url")

            elif plat == "gitlab":
                lookup_url = f"https://gitlab.com/api/v4/users/{quote(uid)}"
                await validate_safe_url_async(lookup_url)
                resp = await client.get(lookup_url)
                if resp.status_code == 200:
                    d = resp.json()
                    if isinstance(d, dict) and d.get("username"):
                        current_handle = str(d["username"])
                        display_name = d.get("name")
                        profile_url = d.get("web_url") or f"https://gitlab.com/{current_handle}"
                        avatar_url = d.get("avatar_url")

            elif plat == "reddit":
                norm_id = uid if uid.startswith("t2_") else f"t2_{uid}"
                lookup_url = (
                    f"https://www.reddit.com/api/user_data_by_account_ids.json?ids={quote(norm_id)}"
                )
                await validate_safe_url_async(lookup_url)
                resp = await client.get(lookup_url)
                if resp.status_code == 200:
                    d = resp.json()
                    entry = d.get(norm_id) if isinstance(d, dict) else None
                    if isinstance(entry, dict) and entry.get("name"):
                        current_handle = str(entry["name"])
                        profile_url = f"https://www.reddit.com/user/{current_handle}"
                        avatar_url = entry.get("profile_img")

            elif plat == "bluesky":
                lookup_url = (
                    f"https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile?actor={quote(uid)}"
                )
                await validate_safe_url_async(lookup_url)
                resp = await client.get(lookup_url)
                if resp.status_code == 200:
                    d = resp.json()
                    if isinstance(d, dict) and d.get("handle"):
                        current_handle = str(d["handle"])
                        display_name = d.get("displayName")
                        profile_url = f"https://bsky.app/profile/{current_handle}"
                        avatar_url = d.get("avatar")

            elif plat == "mastodon":
                lookup_url = f"https://mastodon.social/api/v1/accounts/{quote(uid)}"
                await validate_safe_url_async(lookup_url)
                resp = await client.get(lookup_url)
                if resp.status_code == 200:
                    d = resp.json()
                    if isinstance(d, dict) and d.get("acct"):
                        current_handle = str(d["acct"])
                        display_name = d.get("display_name")
                        profile_url = d.get("url")
                        avatar_url = d.get("avatar")

            elif plat == "steam":
                lookup_url = f"https://steamcommunity.com/profiles/{quote(uid)}?xml=1"
                await validate_safe_url_async(lookup_url)
                resp = await client.get(lookup_url)
                if resp.status_code == 200 and "<steamID64>" in resp.text:
                    m_custom = _STEAM_CUSTOM_URL_RE.search(resp.text)
                    m_name = _STEAM_NAME_RE.search(resp.text)
                    current_handle = (m_custom.group(1).strip() if m_custom else "") or (
                        m_name.group(1).strip() if m_name else uid
                    )
                    display_name = m_name.group(1).strip() if m_name else None
                    profile_url = f"https://steamcommunity.com/profiles/{uid}"

            elif plat == "telegram":
                bot_token = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
                if not bot_token:
                    return {
                        "status": "byok_required",
                        "platform": "telegram",
                        "immutable_id": uid,
                        "note": "Configure TELEGRAM_BOT_TOKEN in Settings to resolve numeric Telegram chat/user IDs via Bot API.",
                    }
                lookup_url = (
                    f"https://api.telegram.org/bot{quote(bot_token)}/getChat?chat_id={quote(uid)}"
                )
                await validate_safe_url_async(lookup_url)
                resp = await client.get(lookup_url)
                if resp.status_code == 200:
                    d = resp.json()
                    res_obj = d.get("result") if isinstance(d, dict) and d.get("ok") else None
                    if isinstance(res_obj, dict):
                        current_handle = res_obj.get("username")
                        display_name = res_obj.get("title") or res_obj.get("first_name")
                        profile_url = f"https://t.me/{current_handle}" if current_handle else None
            else:
                return {"status": "unsupported_platform", "platform": plat, "immutable_id": uid}
    except Exception as exc:
        return {
            "status": "error",
            "platform": plat,
            "immutable_id": uid,
            "error": type(exc).__name__,
        }

    found = bool(current_handle)
    handle_changed: bool | None = None
    if found and previous_handle and current_handle:
        prev_norm = previous_handle.strip().lstrip("@").lower()
        curr_norm = current_handle.strip().lstrip("@").lower()
        handle_changed = prev_norm != curr_norm and not curr_norm.startswith(f"{prev_norm}.")

    return {
        "status": "resolved" if found else "not_found",
        "platform": plat,
        "immutable_id": uid,
        "current_handle": current_handle,
        "previous_handle": previous_handle,
        "handle_changed": handle_changed,
        "display_name": display_name,
        "profile_url": profile_url,
        "avatar_url": avatar_url,
        "permanent_lookup_url": lookup_url if plat != "telegram" else None,
    }


class UsernameImmutableIdModule(OSINTModule):
    """Extracts permanent numeric/DID user IDs across GitHub, GitLab, Reddit, Bluesky, Mastodon, Steam & Telegram."""

    @property
    def metadata(self) -> ModuleMetadata:
        return ModuleMetadata(
            id="username.immutable_id_pivot",
            name="Immutable User-ID Pivot",
            version="1.0.0",
            supported_targets=[TargetType.username],
            source_name="GitHub / GitLab / Reddit / Bluesky DID / Mastodon / Steam / Telegram",
            source_url="https://api.github.com",
            description=(
                "Extracts permanent numeric IDs and decentralized DIDs (GitHub ID, GitLab ID, "
                "Reddit t2_id, Bluesky DID, Mastodon ID, SteamID64, Telegram numeric ID) so "
                "analysts can continue tracking an account even after a username change."
            ),
            category="social",
            access_type="public_api",
            license="MIT",
            is_free=True,
            requires_api_key=False,
            timeout=15.0,
            max_requests=7,
            limitations=[
                "Telegram numeric chat ID resolution requires an optional TELEGRAM_BOT_TOKEN in Settings.",
            ],
        )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        ctx = context or {}
        inv_id = str(ctx.get("investigation_id") or "")
        observed_at = datetime.now(UTC).isoformat()
        handle = target.strip().lstrip("@")
        if not handle:
            return []

        gh_url = f"https://api.github.com/users/{quote(handle)}"
        gl_url = f"https://gitlab.com/api/v4/users?username={quote(handle)}"
        rd_url = f"https://www.reddit.com/user/{quote(handle)}/about.json"
        bsky_url = f"https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile?actor={quote(handle)}.bsky.social"
        mast_url = f"https://mastodon.social/api/v1/accounts/lookup?acct={quote(handle)}"
        steam_url = f"https://steamcommunity.com/id/{quote(handle)}?xml=1"

        for u in (gh_url, gl_url, rd_url, bsky_url, mast_url, steam_url):
            await validate_safe_url_async(u)

        tg_token = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
        tg_url: str | None = None
        if tg_token:
            tg_url = (
                f"https://api.telegram.org/bot{quote(tg_token)}/getChat?chat_id=@{quote(handle)}"
            )
            await validate_safe_url_async(tg_url)

        client_kwargs: dict[str, Any] = {
            "timeout": httpx.Timeout(6.0, connect=3.5),
            "follow_redirects": True,
            "headers": {"User-Agent": "OpenTrace-OSINT/1.0", "Accept": "application/json"},
        }
        if ctx.get("immutable_id_transport") is not None:
            client_kwargs["transport"] = ctx["immutable_id_transport"]

        records: list[dict[str, Any]] = []

        async with create_safe_client(**client_kwargs) as client:
            coros = [
                client.get(gh_url),
                client.get(gl_url),
                client.get(rd_url),
                client.get(bsky_url),
                client.get(mast_url),
                client.get(steam_url),
            ]
            if tg_url:
                coros.append(client.get(tg_url))

            res_list = await asyncio.gather(*coros, return_exceptions=True)

            # 1. GitHub
            r_gh = res_list[0]
            if not isinstance(r_gh, BaseException) and r_gh.status_code == 200:
                try:
                    d = r_gh.json()
                    if isinstance(d, dict) and d.get("id"):
                        uid = str(d["id"])
                        records.append(
                            {
                                "platform": "github",
                                "immutable_id": uid,
                                "id_type": "numeric_id",
                                "current_handle": d.get("login") or handle,
                                "permanent_lookup_url": f"https://api.github.com/user/{uid}",
                                "profile_url": d.get("html_url") or f"https://github.com/{handle}",
                            }
                        )
                except Exception:
                    pass

            # 2. GitLab
            r_gl = res_list[1]
            if not isinstance(r_gl, BaseException) and r_gl.status_code == 200:
                try:
                    rows = r_gl.json()
                    if (
                        isinstance(rows, list)
                        and rows
                        and isinstance(rows[0], dict)
                        and rows[0].get("id")
                    ):
                        uid = str(rows[0]["id"])
                        records.append(
                            {
                                "platform": "gitlab",
                                "immutable_id": uid,
                                "id_type": "numeric_id",
                                "current_handle": rows[0].get("username") or handle,
                                "permanent_lookup_url": f"https://gitlab.com/api/v4/users/{uid}",
                                "profile_url": rows[0].get("web_url")
                                or f"https://gitlab.com/{handle}",
                            }
                        )
                except Exception:
                    pass

            # 3. Reddit
            r_rd = res_list[2]
            if not isinstance(r_rd, BaseException) and r_rd.status_code == 200:
                try:
                    d = r_rd.json()
                    rd_data = d.get("data") if isinstance(d, dict) else None
                    if isinstance(rd_data, dict) and rd_data.get("id"):
                        uid = f"t2_{rd_data['id']}"
                        records.append(
                            {
                                "platform": "reddit",
                                "immutable_id": uid,
                                "id_type": "reddit_fullname_id",
                                "current_handle": rd_data.get("name") or handle,
                                "permanent_lookup_url": f"https://www.reddit.com/api/user_data_by_account_ids.json?ids={uid}",
                                "profile_url": f"https://www.reddit.com/user/{handle}",
                            }
                        )
                except Exception:
                    pass

            # 4. Bluesky DID
            r_bs = res_list[3]
            if not isinstance(r_bs, BaseException) and r_bs.status_code == 200:
                try:
                    d = r_bs.json()
                    if isinstance(d, dict) and d.get("did"):
                        did = str(d["did"])
                        records.append(
                            {
                                "platform": "bluesky",
                                "immutable_id": did,
                                "id_type": "atproto_did",
                                "current_handle": d.get("handle") or f"{handle}.bsky.social",
                                "permanent_lookup_url": f"https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile?actor={quote(did)}",
                                "profile_url": f"https://bsky.app/profile/{did}",
                            }
                        )
                except Exception:
                    pass

            # 5. Mastodon
            r_ms = res_list[4]
            if not isinstance(r_ms, BaseException) and r_ms.status_code == 200:
                try:
                    d = r_ms.json()
                    if isinstance(d, dict) and d.get("id"):
                        uid = str(d["id"])
                        records.append(
                            {
                                "platform": "mastodon",
                                "immutable_id": uid,
                                "id_type": "numeric_id",
                                "current_handle": d.get("acct") or handle,
                                "permanent_lookup_url": f"https://mastodon.social/api/v1/accounts/{uid}",
                                "profile_url": d.get("url") or f"https://mastodon.social/@{handle}",
                            }
                        )
                except Exception:
                    pass

            # 6. SteamID64
            r_st = res_list[5]
            if not isinstance(r_st, BaseException) and r_st.status_code == 200:
                m_id = _STEAM_ID64_RE.search(r_st.text[:16384])
                if m_id:
                    sid64 = m_id.group(1)
                    records.append(
                        {
                            "platform": "steam",
                            "immutable_id": sid64,
                            "id_type": "steamid64",
                            "current_handle": handle,
                            "permanent_lookup_url": f"https://steamcommunity.com/profiles/{sid64}?xml=1",
                            "profile_url": f"https://steamcommunity.com/profiles/{sid64}",
                        }
                    )

            # 7. Telegram (BYOK Bot API)
            if tg_url and len(res_list) > 6:
                r_tg = res_list[6]
                if not isinstance(r_tg, BaseException) and r_tg.status_code == 200:
                    try:
                        d = r_tg.json()
                        res_obj = d.get("result") if isinstance(d, dict) and d.get("ok") else None
                        if isinstance(res_obj, dict) and res_obj.get("id") is not None:
                            tid = str(res_obj["id"])
                            records.append(
                                {
                                    "platform": "telegram",
                                    "immutable_id": tid,
                                    "id_type": "telegram_numeric_id",
                                    "current_handle": res_obj.get("username") or handle,
                                    "permanent_lookup_url": None,
                                    "profile_url": f"https://t.me/{handle}",
                                }
                            )
                    except Exception:
                        pass

        found_any = bool(records)
        ev = (
            f"Immutable User-ID Pivot for @{handle}: captured {len(records)} permanent ID(s) "
            f"across [{', '.join(r['platform'] for r in records) or 'none'}]."
        )
        primary_url = (
            records[0]["profile_url"] if records else f"https://github.com/{quote(handle)}"
        )

        return [
            {
                "id": f"immutable-ids-{handle.lower()}",
                "investigation_id": inv_id,
                "module_id": self.metadata.id,
                "source_id": self.metadata.id,
                "source_name": "Immutable User-ID Pivot",
                "source_url": primary_url,
                "public_evidence_url": primary_url,
                "target_type": TargetType.username.value,
                "matched_identifier": handle,
                "status": FindingStatus.found.value if found_any else FindingStatus.info.value,
                "source_status": SourceStatus.succeeded.value,
                "verification_status": (
                    VerificationStatus.verified.value
                    if found_any
                    else VerificationStatus.unverified.value
                ),
                "finding_type": "immutable_user_ids",
                "title": (
                    f"Immutable Platform IDs Captured ({len(records)} platforms)"
                    if found_any
                    else f"No Immutable Platform IDs Captured (@{handle})"
                ),
                "evidence": ev,
                "observed_at": observed_at,
                "confidence": Confidence.high.value if found_any else Confidence.low.value,
                "evidence_hash": compute_evidence_hash(primary_url, 200, ev),
                "data": {
                    "username": handle,
                    "immutable_id_count": len(records),
                    "immutable_ids": records,
                },
            }
        ]
