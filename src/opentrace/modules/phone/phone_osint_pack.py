"""Phone OSINT Expansion Pack: HLR/MNP Porting (BYOK), Multi-Format Dork Pivot, and Payment/Contact Hints."""

from __future__ import annotations

import base64
import os
import re
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote

import httpx
import phonenumbers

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


def generate_phone_formats(target: str) -> dict[str, Any]:
    """Generate E.164, international, national, 00-prefix, and hyphenated phone formats for dorking."""
    digits = re.sub(r"[^\d]", "", target)
    if len(digits) < 7 or len(digits) > 16:
        return {"e164": "", "formats": []}

    e164 = f"+{digits}"
    formats: list[str] = [e164, digits, f"00{digits}"]
    region_code: str | None = None

    try:
        parsed = phonenumbers.parse(e164, None)
        if phonenumbers.is_valid_number(parsed):
            region_code = phonenumbers.region_code_for_number(parsed)
            intl = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL)
            nat = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.NATIONAL)
            nat_compact = re.sub(r"[^\d]", "", nat)
            for cand in (intl, nat, nat_compact, nat.replace(" ", "-"), intl.replace(" ", "-")):
                if cand and cand not in formats:
                    formats.append(cand)
    except Exception:
        pass

    return {
        "e164": e164,
        "digits": digits,
        "region_code": region_code,
        "formats": formats[:10],
    }


class PhoneHlrPortingIntelModule(OSINTModule):
    """Queries optional BYOK Twilio Lookup v2 or Vonage Number Insight for MNP porting & HLR status."""

    @property
    def metadata(self) -> ModuleMetadata:
        return ModuleMetadata(
            id="phone.hlr_porting_intel",
            name="HLR & MNP Porting Intelligence",
            version="1.0.0",
            supported_targets=[TargetType.phone],
            source_name="Twilio Lookup v2 / Vonage Number Insight",
            source_url="https://lookups.twilio.com",
            description=(
                "Queries optional BYOK HLR/MNP Lookup APIs (Twilio Lookup v2, Vonage Number Insight) "
                "to detect number porting (original vs current carrier), line type, and roaming status."
            ),
            category="phone",
            access_type="api_key",
            license="MIT",
            is_free=False,
            requires_api_key=False,
            timeout=10.0,
            max_requests=2,
            limitations=[
                "Requires optional BYOK keys (TWILIO_ACCOUNT_SID + TWILIO_AUTH_TOKEN or VONAGE_API_KEY + VONAGE_API_SECRET).",
            ],
        )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        ctx = context or {}
        inv_id = str(ctx.get("investigation_id") or "")
        observed_at = datetime.now(UTC).isoformat()

        info = generate_phone_formats(target)
        e164 = info["e164"]
        if not e164:
            return []

        tw_sid = os.environ.get("TWILIO_ACCOUNT_SID", "").strip()
        tw_tok = os.environ.get("TWILIO_AUTH_TOKEN", "").strip()
        vn_key = os.environ.get("VONAGE_API_KEY", "").strip()
        vn_sec = os.environ.get("VONAGE_API_SECRET", "").strip()

        client_kwargs: dict[str, Any] = {
            "timeout": httpx.Timeout(7.0, connect=3.5),
            "headers": {"User-Agent": "OpenTrace-OSINT/1.0", "Accept": "application/json"},
        }
        if ctx.get("phone_hlr_transport") is not None:
            client_kwargs["transport"] = ctx["phone_hlr_transport"]

        results: dict[str, Any] = {}
        ported: bool | None = None
        current_carrier: str | None = None
        original_carrier: str | None = None

        async with create_safe_client(**client_kwargs) as client:
            if tw_sid and tw_tok:
                tw_url = f"https://lookups.twilio.com/v2/PhoneNumbers/{quote(e164)}?Fields=line_type_intelligence"
                await validate_safe_url_async(tw_url)
                auth_b64 = base64.b64encode(f"{tw_sid}:{tw_tok}".encode()).decode("ascii")
                try:
                    resp = await client.get(tw_url, headers={"Authorization": f"Basic {auth_b64}"})
                    if resp.status_code == 200:
                        td = resp.json()
                        lti = td.get("line_type_intelligence") if isinstance(td, dict) else None
                        if isinstance(lti, dict):
                            current_carrier = lti.get("carrier_name")
                            results["twilio_v2"] = {
                                "valid": td.get("valid"),
                                "country_code": td.get("country_code"),
                                "carrier_name": current_carrier,
                                "line_type": lti.get("type"),
                                "mobile_country_code": lti.get("mobile_country_code"),
                                "mobile_network_code": lti.get("mobile_network_code"),
                            }
                except Exception:
                    pass

            if vn_key and vn_sec:
                vn_url = (
                    f"https://api.nexmo.com/ni/advanced/json"
                    f"?api_key={quote(vn_key)}&api_secret={quote(vn_sec)}&number={info['digits']}"
                )
                await validate_safe_url_async(vn_url)
                try:
                    resp = await client.get(vn_url)
                    if resp.status_code == 200:
                        vd = resp.json()
                        if isinstance(vd, dict) and vd.get("status") == 0:
                            cur = vd.get("current_carrier") or {}
                            orig = vd.get("original_carrier") or {}
                            current_carrier = current_carrier or (
                                cur.get("name") if isinstance(cur, dict) else None
                            )
                            original_carrier = orig.get("name") if isinstance(orig, dict) else None
                            ported_val = vd.get("ported")
                            ported = (
                                ported_val == "ported"
                                if isinstance(ported_val, str)
                                else bool(ported_val)
                            )
                            results["vonage_ni"] = {
                                "current_carrier": current_carrier,
                                "original_carrier": original_carrier,
                                "ported": ported,
                                "reachable": vd.get("reachable"),
                                "roaming": vd.get("roaming"),
                            }
                except Exception:
                    pass

        configured = bool((tw_sid and tw_tok) or (vn_key and vn_sec))
        has_data = bool(results)
        ev = (
            f"HLR/MNP lookup for {e164}: carrier={current_carrier or 'unknown'}, "
            f"original_carrier={original_carrier or 'n/a'}, ported={ported}, "
            f"BYOK={'configured' if configured else 'unconfigured'}."
        )

        return [
            {
                "id": f"phone-hlr-{info['digits']}",
                "investigation_id": inv_id,
                "module_id": self.metadata.id,
                "source_id": self.metadata.id,
                "source_name": "HLR & MNP Porting Intel",
                "source_url": "https://lookups.twilio.com",
                "public_evidence_url": "https://lookups.twilio.com",
                "target_type": TargetType.phone.value,
                "matched_identifier": e164,
                "status": FindingStatus.found.value if has_data else FindingStatus.info.value,
                "source_status": SourceStatus.succeeded.value,
                "verification_status": (
                    VerificationStatus.verified.value
                    if has_data
                    else VerificationStatus.unverified.value
                ),
                "finding_type": "phone_hlr_porting",
                "title": (
                    f"HLR/MNP Carrier: {current_carrier}"
                    if current_carrier
                    else f"HLR/MNP Porting Status ({e164})"
                ),
                "evidence": ev,
                "observed_at": observed_at,
                "confidence": Confidence.high.value if has_data else Confidence.low.value,
                "evidence_hash": compute_evidence_hash("https://lookups.twilio.com", 200, ev),
                "data": {
                    "phone": e164,
                    "byok_configured": configured,
                    "current_carrier": current_carrier,
                    "original_carrier": original_carrier,
                    "ported": ported,
                    "providers": results,
                },
            }
        ]


class PhoneMultiFormatDorkPivotModule(OSINTModule):
    """Generates multi-format phone representations and safe public web/classifieds/paste dork queries."""

    @property
    def metadata(self) -> ModuleMetadata:
        return ModuleMetadata(
            id="phone.multiformat_dork_pivot",
            name="Multi-Format Phone Dorking & Archive Pivot",
            version="1.0.0",
            supported_targets=[TargetType.phone],
            source_name="Multi-Format Phone Search & Archive",
            source_url="https://duckduckgo.com",
            description=(
                "Generates international, national, 00-prefix, and hyphenated phone formats "
                "plus ready-to-run search dorks for web indexes, classifieds, and public pastes."
            ),
            category="phone",
            access_type="public_web",
            license="MIT",
            is_free=True,
            requires_api_key=False,
            timeout=6.0,
            max_requests=1,
            limitations=[
                "Generates deterministic multi-format OSINT queries for analyst pivoting.",
            ],
        )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        ctx = context or {}
        inv_id = str(ctx.get("investigation_id") or "")
        observed_at = datetime.now(UTC).isoformat()

        info = generate_phone_formats(target)
        e164 = info["e164"]
        if not e164:
            return []

        fmts = info["formats"]
        or_query = " OR ".join(f'"{f}"' for f in fmts[:5])
        dorks = {
            "google_exact_all_formats": f"https://www.google.com/search?q={quote(or_query)}",
            "duckduckgo_all_formats": f"https://duckduckgo.com/?q={quote(or_query)}",
            "bing_all_formats": f"https://www.bing.com/search?q={quote(or_query)}",
            "google_pastes_and_docs": f"https://www.google.com/search?q={quote(f'({or_query}) (site:pastebin.com OR filetype:pdf OR filetype:xlsx)')}",
            "google_social_mentions": f"https://www.google.com/search?q={quote(f'({or_query}) (site:facebook.com OR site:instagram.com OR site:linkedin.com OR site:t.me)')}",
        }

        ev = f"Generated {len(fmts)} phone format variants and {len(dorks)} multi-format OSINT dork queries for {e164}."
        return [
            {
                "id": f"phone-dorks-{info['digits']}",
                "investigation_id": inv_id,
                "module_id": self.metadata.id,
                "source_id": self.metadata.id,
                "source_name": "Multi-Format Phone Dork Pivot",
                "source_url": dorks["duckduckgo_all_formats"],
                "public_evidence_url": dorks["duckduckgo_all_formats"],
                "target_type": TargetType.phone.value,
                "matched_identifier": e164,
                "status": FindingStatus.info.value,
                "source_status": SourceStatus.succeeded.value,
                "verification_status": VerificationStatus.unverified.value,
                "finding_type": "phone_multiformat_dorks",
                "title": f"Multi-Format Phone Dorks ({len(fmts)} formats)",
                "evidence": ev,
                "observed_at": observed_at,
                "confidence": Confidence.low.value,
                "evidence_hash": compute_evidence_hash(dorks["duckduckgo_all_formats"], 200, ev),
                "data": {
                    "phone": e164,
                    "region_code": info["region_code"],
                    "formats": fmts,
                    "or_query": or_query,
                    "dork_links": dorks,
                },
            }
        ]


class PhonePublicPaymentHintsModule(OSINTModule):
    """Builds authorized public payment/directory lookup links & checks public contact hints."""

    @property
    def metadata(self) -> ModuleMetadata:
        return ModuleMetadata(
            id="phone.public_payment_hints",
            name="Public Payment & Business Contact Hints",
            version="1.0.0",
            supported_targets=[TargetType.phone],
            source_name="Public Payment & Business Directories",
            source_url="https://www.paypal.com",
            description=(
                "Produces safe public lookup links for business contact directories, "
                "WhatsApp Business / Telegram click-to-chat, and public payment/freelance profiles."
            ),
            category="phone",
            access_type="public_web",
            license="MIT",
            is_free=True,
            requires_api_key=False,
            timeout=6.0,
            max_requests=1,
            limitations=[
                "Does not probe private banking or authenticated payment APIs; provides public OSINT directory pivots only.",
            ],
        )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        ctx = context or {}
        inv_id = str(ctx.get("investigation_id") or "")
        observed_at = datetime.now(UTC).isoformat()

        info = generate_phone_formats(target)
        e164 = info["e164"]
        if not e164:
            return []

        digits = info["digits"]
        biz_q = f'"{e164}" (paypal OR venmo OR cashapp OR instapay OR stripe OR contact)'
        oc_q = f'"{e164}" site:opencorporates.com'
        hints = {
            "whatsapp_business_link": f"https://wa.me/{digits}",
            "telegram_phone_link": f"https://t.me/+{digits}",
            "google_business_contact": f"https://www.google.com/search?q={quote(biz_q)}",
            "opencorporates_phone_search": f"https://www.google.com/search?q={quote(oc_q)}",
        }
        ev = f"Prepared {len(hints)} public payment and business-contact pivot links for {e164}."
        return [
            {
                "id": f"phone-pay-{digits}",
                "investigation_id": inv_id,
                "module_id": self.metadata.id,
                "source_id": self.metadata.id,
                "source_name": "Public Payment & Contact Hints",
                "source_url": hints["google_business_contact"],
                "public_evidence_url": hints["google_business_contact"],
                "target_type": TargetType.phone.value,
                "matched_identifier": e164,
                "status": FindingStatus.info.value,
                "source_status": SourceStatus.succeeded.value,
                "verification_status": VerificationStatus.unverified.value,
                "finding_type": "phone_payment_hints",
                "title": f"Public Payment & Business Contact Pivots ({e164})",
                "evidence": ev,
                "observed_at": observed_at,
                "confidence": Confidence.low.value,
                "evidence_hash": compute_evidence_hash(hints["google_business_contact"], 200, ev),
                "data": {
                    "phone": e164,
                    "payment_and_contact_links": hints,
                },
            }
        ]
