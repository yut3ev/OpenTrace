"""Phone Messaging App Presence & Authorized Caller ID BYOK Bridge Module."""

from __future__ import annotations

import asyncio
import html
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

_OG_TITLE_RE = re.compile(
    r'<meta[^>]+property=["\']og:title["\'][^>]+content=["\']([^"\']+)["\']',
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


def _strip_tags(s: str) -> str:
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", "", s))).strip()


class PhoneMessagingCallerIdModule(OSINTModule):
    """Checks messaging app public endpoints (WhatsApp/Telegram) and BYOK Caller ID APIs."""

    @property
    def metadata(self) -> ModuleMetadata:
        return ModuleMetadata(
            id="phone.messaging_caller_id",
            name="Messaging Apps & Caller ID Bridge",
            version="1.0.0",
            supported_targets=[TargetType.phone],
            source_name="WhatsApp / Telegram / BYOK Caller ID",
            source_url="https://wa.me",
            description=(
                "Inspects public click-to-chat metadata for WhatsApp and Telegram, builds "
                "safe Signal/Viber deep links, and queries configured BYOK Caller ID / HLR APIs "
                "(Numverify, AbstractAPI, Truecaller)."
            ),
            category="phone",
            access_type="public_web",
            license="MIT",
            is_free=True,
            requires_api_key=False,
            timeout=12.0,
            max_requests=5,
            limitations=[
                "Public wa.me and t.me endpoints do not confirm private personal accounts unless a public business name or public Telegram username is exposed.",
                "Caller ID subscriber names require an authorized BYOK key (NUMVERIFY_API_KEY, ABSTRACT_PHONE_API_KEY, or TRUECALLER_API_KEY) in Settings.",
            ],
        )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        ctx = context or {}
        inv_id = str(ctx.get("investigation_id") or "")
        observed_at = datetime.now(UTC).isoformat()

        digits = re.sub(r"[^\d]", "", target)
        if len(digits) < 7 or len(digits) > 16:
            return []
        e164 = f"+{digits}"

        wa_url = f"https://wa.me/{digits}"
        tg_url = f"https://t.me/+{digits}"
        for u in (wa_url, tg_url):
            await validate_safe_url_async(u)

        abstract_key = os.environ.get("ABSTRACT_PHONE_API_KEY", "").strip()
        numverify_key = os.environ.get("NUMVERIFY_API_KEY", "").strip()
        truecaller_key = os.environ.get("TRUECALLER_API_KEY", "").strip()

        client_kwargs: dict[str, Any] = {
            "timeout": httpx.Timeout(6.0, connect=3.5),
            "follow_redirects": True,
            "headers": {
                "User-Agent": (
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
                )
            },
        }
        if ctx.get("phone_bridge_transport") is not None:
            client_kwargs["transport"] = ctx["phone_bridge_transport"]

        findings: list[dict[str, Any]] = []
        messaging_apps: dict[str, dict[str, Any]] = {
            "whatsapp": {"status": "unverified", "url": wa_url},
            "telegram": {"status": "unverified", "url": tg_url},
            "signal": {"status": "deep_link_only", "url": f"https://signal.me/#p/{e164}"},
            "viber": {"status": "deep_link_only", "url": f"viber://chat?number={quote(e164)}"},
        }
        caller_id_info: dict[str, Any] = {}
        discovered_handles: list[str] = []
        discovered_name: str | None = None

        async with create_safe_client(**client_kwargs) as client:
            wa_res, tg_res = await asyncio.gather(
                client.get(wa_url),
                client.get(tg_url),
                return_exceptions=True,
            )

            # 1. Inspect WhatsApp public preview
            if not isinstance(wa_res, BaseException):
                if wa_res.status_code in (403, 429):
                    messaging_apps["whatsapp"]["status"] = "blocked"
                elif wa_res.status_code == 200:
                    m_og = _OG_TITLE_RE.search(wa_res.text[:65536])
                    og_title = html.unescape(m_og.group(1)).strip() if m_og else ""
                    if (
                        og_title
                        and "share on whatsapp" not in og_title.lower()
                        and "whatsapp" != og_title.lower()
                    ):
                        messaging_apps["whatsapp"]["status"] = "public_business_or_name_exposed"
                        messaging_apps["whatsapp"]["display_name"] = og_title
                        discovered_name = discovered_name or og_title
                    else:
                        messaging_apps["whatsapp"]["status"] = "click_to_chat_reachable"

            # 2. Inspect Telegram public t.me/+digits preview
            if not isinstance(tg_res, BaseException):
                if tg_res.status_code in (403, 429):
                    messaging_apps["telegram"]["status"] = "blocked"
                elif tg_res.status_code == 200:
                    m_title = _TG_TITLE_RE.search(tg_res.text[:65536])
                    m_extra = _TG_EXTRA_RE.search(tg_res.text[:65536])
                    tg_title = _strip_tags(m_title.group(1)) if m_title else ""
                    tg_extra = _strip_tags(m_extra.group(1)) if m_extra else ""
                    if tg_title and "telegram" not in tg_title.lower():
                        messaging_apps["telegram"]["status"] = "public_profile_exposed"
                        messaging_apps["telegram"]["display_name"] = tg_title
                        discovered_name = discovered_name or tg_title
                        if tg_extra.startswith("@"):
                            handle = tg_extra.lstrip("@").strip()
                            messaging_apps["telegram"]["username"] = handle
                            if handle:
                                discovered_handles.append(handle)
                    else:
                        messaging_apps["telegram"]["status"] = "no_public_profile"

            # 3. Optional BYOK Authorized Caller ID / Carrier APIs
            if abstract_key:
                abs_url = f"https://phonevalidation.abstractapi.com/v1/?api_key={quote(abstract_key)}&phone={quote(e164)}"
                await validate_safe_url_async(abs_url)
                try:
                    ar = await client.get(abs_url)
                    if ar.status_code == 200:
                        ad = ar.json()
                        caller_id_info["abstractapi"] = {
                            "valid": ad.get("valid"),
                            "carrier": ad.get("carrier"),
                            "line_type": ad.get("type"),
                            "country": (ad.get("country") or {}).get("name")
                            if isinstance(ad.get("country"), dict)
                            else None,
                            "location": ad.get("location"),
                        }
                except Exception:
                    pass

            if numverify_key:
                nv_url = f"https://apilayer.net/api/validate?access_key={quote(numverify_key)}&number={digits}"
                await validate_safe_url_async(nv_url)
                try:
                    nr = await client.get(nv_url)
                    if nr.status_code == 200:
                        nd = nr.json()
                        if nd.get("valid") is not None:
                            caller_id_info["numverify"] = {
                                "valid": nd.get("valid"),
                                "carrier": nd.get("carrier"),
                                "line_type": nd.get("line_type"),
                                "country_name": nd.get("country_name"),
                                "location": nd.get("location"),
                            }
                except Exception:
                    pass

            if truecaller_key:
                tc_url = os.environ.get(
                    "TRUECALLER_API_URL",
                    f"https://search5-noneu.truecaller.com/v2/search?q={digits}&type=4",
                )
                try:
                    await validate_safe_url_async(tc_url)
                    tr = await client.get(
                        tc_url,
                        headers={"Authorization": f"Bearer {truecaller_key}"},
                    )
                    if tr.status_code == 200:
                        td = tr.json()
                        entries = td.get("data") if isinstance(td, dict) else None
                        if isinstance(entries, list) and entries and isinstance(entries[0], dict):
                            name = entries[0].get("name")
                            if isinstance(name, str) and name.strip():
                                discovered_name = discovered_name or name.strip()
                            caller_id_info["truecaller"] = {
                                "name": name,
                                "score": entries[0].get("score"),
                            }
                except Exception:
                    pass

        byok_configured = bool(abstract_key or numverify_key or truecaller_key)
        has_confirmed_identity = bool(discovered_name or discovered_handles or caller_id_info)

        ev = (
            f"Messaging & Caller ID bridge for {e164}: "
            f"WhatsApp={messaging_apps['whatsapp']['status']}, "
            f"Telegram={messaging_apps['telegram']['status']}, "
            f"BYOK Caller ID={'configured' if byok_configured else 'unconfigured (optional keys)'}"
            + (f", name={discovered_name!r}" if discovered_name else "")
            + (f", handles={discovered_handles}" if discovered_handles else "")
            + "."
        )

        findings.append(
            {
                "id": f"phone-msg-{digits}",
                "investigation_id": inv_id,
                "module_id": self.metadata.id,
                "source_id": self.metadata.id,
                "source_name": "Messaging Apps & Caller ID Bridge",
                "source_url": wa_url,
                "public_evidence_url": tg_url if discovered_handles else wa_url,
                "target_type": TargetType.phone.value,
                "matched_identifier": e164,
                "display_name": discovered_name,
                "status": FindingStatus.found.value
                if has_confirmed_identity
                else FindingStatus.info.value,
                "source_status": SourceStatus.succeeded.value,
                "verification_status": (
                    VerificationStatus.verified.value
                    if has_confirmed_identity
                    else VerificationStatus.unverified.value
                ),
                "finding_type": "phone_messaging_bridge",
                "title": (
                    f"Messaging & Caller ID Match ({discovered_name or e164})"
                    if has_confirmed_identity
                    else f"Messaging Deep-Links & Bridge Summary ({e164})"
                ),
                "evidence": ev,
                "observed_at": observed_at,
                "confidence": Confidence.high.value
                if discovered_handles or discovered_name
                else Confidence.low.value,
                "evidence_hash": compute_evidence_hash(wa_url, 200, ev),
                "data": {
                    "phone": e164,
                    "e164": e164,
                    "messaging_apps": messaging_apps,
                    "caller_id": caller_id_info,
                    "byok_caller_id_configured": byok_configured,
                    "discovered_name": discovered_name,
                    "discovered_handles": discovered_handles,
                    "telegram_username": discovered_handles[0] if discovered_handles else None,
                },
            }
        )
        return findings
