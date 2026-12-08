"""Authorized BYOK Telecom & Caller-ID Pack (Twilio Lookup v2, Vonage Number Insight, AbstractAPI Phone, IPQS).

All 4 adapters use official, lawful telecom APIs via user-configured BYOK credentials
in the encrypted Credentials Vault. Zero unauthorized scraping or password-reset probing.
"""

from __future__ import annotations

import base64
import os
from typing import Any
from urllib.parse import quote

import httpx

from opentrace.api.schemas.common import Confidence, FindingStatus, SourceStatus, TargetType
from opentrace.config import get_settings
from opentrace.core.ssrf import create_safe_client, validate_safe_url_async
from opentrace.modules.base import ModuleMetadata, OSINTModule
from opentrace.modules.phone.phone_expansion_pack import _make_phone_finding, _normalize_e164


class PhoneTwilioLookupV2Module(OSINTModule):
    """Official Twilio Lookup v2 API for live MNP carrier, line type, MCC/MNC, and CNAM caller name."""

    _metadata = ModuleMetadata(
        id="phone.twilio_lookup_v2",
        name="Twilio Lookup v2 (Live Carrier, Line Type & CNAM)",
        version="1.0.0",
        supported_targets=[TargetType.phone],
        source_name="Twilio Lookup v2",
        source_url="https://lookups.twilio.com/v2/PhoneNumbers",
        description="Queries official Twilio Lookup v2 API (BYOK) for live ported carrier, line type intelligence (mobile/voip/landline), MCC/MNC, and CNAM caller name.",
        category="phone",
        access_type="authorized_api",
        enabled=True,
        requires_api_key=True,
        is_free=False,
        implementation_status="implemented",
        limitations=[
            "Requires TWILIO_ACCOUNT_SID + TWILIO_AUTH_TOKEN in Settings -> Credentials Vault."
        ],
        timeout=7.0,
        max_requests=1,
    )

    @property
    def metadata(self) -> ModuleMetadata:
        return self._metadata

    def is_configured(self) -> bool:
        return bool(
            os.environ.get("TWILIO_ACCOUNT_SID", "").strip()
            and os.environ.get("TWILIO_AUTH_TOKEN", "").strip()
        )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        inv_id = (context or {}).get("investigation_id", "")
        e164, digits = _normalize_e164(target)
        if not digits:
            return []
        sid = os.environ.get("TWILIO_ACCOUNT_SID", "").strip()
        tok = os.environ.get("TWILIO_AUTH_TOKEN", "").strip()
        if not (sid and tok):
            return [
                _make_phone_finding(
                    self,
                    target,
                    inv_id,
                    self.metadata.source_url,
                    FindingStatus.unknown,
                    SourceStatus.skipped,
                    "Twilio Lookup v2 skipped (BYOK key not configured)",
                    "Configure TWILIO_ACCOUNT_SID + TWILIO_AUTH_TOKEN in Credentials Vault for live MNP/CNAM lookup.",
                    Confidence.none,
                    {"phone": e164, "configured": False},
                )
            ]

        url = (
            f"https://lookups.twilio.com/v2/PhoneNumbers/{quote(e164)}"
            "?Fields=line_type_intelligence,caller_name"
        )
        auth_b64 = base64.b64encode(f"{sid}:{tok}".encode()).decode("ascii")
        try:
            await validate_safe_url_async(url)
            async with create_safe_client(
                timeout=httpx.Timeout(self.metadata.timeout, connect=3.5),
                headers={
                    "Authorization": f"Basic {auth_b64}",
                    "User-Agent": get_settings().user_agent,
                    "Accept": "application/json",
                },
            ) as client:
                resp = await client.get(url)
            if resp.status_code == 200:
                js = resp.json()
                raw_lt = js.get("line_type_intelligence")
                lt: dict[str, Any] = raw_lt if isinstance(raw_lt, dict) else {}
                raw_cn = js.get("caller_name")
                cn: dict[str, Any] = raw_cn if isinstance(raw_cn, dict) else {}
                carrier = str(lt.get("carrier_name") or "Unknown Carrier")
                line_type = str(lt.get("type") or "unknown")
                caller_name = str(cn.get("caller_name") or "").strip()
                valid = bool(js.get("valid", True))
                country = str(js.get("country_code") or "")
                summary = f"Carrier: {carrier} ({line_type}) | Country: {country}" + (
                    f" | CNAM: {caller_name}" if caller_name else ""
                )
                return [
                    _make_phone_finding(
                        self,
                        target,
                        inv_id,
                        "https://www.twilio.com/docs/lookup/v2-api",
                        FindingStatus.found if valid else FindingStatus.not_found,
                        SourceStatus.succeeded if valid else SourceStatus.no_match,
                        f"Twilio Lookup v2: {caller_name or carrier} ({line_type})",
                        summary,
                        Confidence.high,
                        {
                            "phone": e164,
                            "valid": valid,
                            "country_code": country,
                            "carrier_name": carrier,
                            "line_type": line_type,
                            "mobile_country_code": lt.get("mobile_country_code"),
                            "mobile_network_code": lt.get("mobile_network_code"),
                            "caller_name": caller_name or None,
                            "caller_type": cn.get("caller_type"),
                        },
                    )
                ]
            return [
                _make_phone_finding(
                    self,
                    target,
                    inv_id,
                    self.metadata.source_url,
                    FindingStatus.unknown,
                    SourceStatus.unavailable,
                    f"Twilio Lookup v2 returned HTTP {resp.status_code}",
                    f"Verify Twilio credentials or account balance (HTTP {resp.status_code}).",
                    Confidence.none,
                    {"phone": e164, "status_code": resp.status_code},
                )
            ]
        except Exception as exc:
            return [
                _make_phone_finding(
                    self,
                    target,
                    inv_id,
                    self.metadata.source_url,
                    FindingStatus.unknown,
                    SourceStatus.unavailable,
                    "Twilio Lookup v2 unavailable",
                    f"{type(exc).__name__}: {str(exc)[:140]}",
                    Confidence.none,
                    {"phone": e164},
                )
            ]


class PhoneVonageNumberInsightModule(OSINTModule):
    """Official Vonage Number Insight Standard API for live MNP porting, current vs original carrier & CNAM."""

    _metadata = ModuleMetadata(
        id="phone.vonage_number_insight",
        name="Vonage Number Insight (MNP Porting & Carrier)",
        version="1.0.0",
        supported_targets=[TargetType.phone],
        source_name="Vonage Number Insight",
        source_url="https://api.nexmo.com/ni/standard/json",
        description="Queries official Vonage Number Insight API (BYOK) for current vs original carrier (porting status), network type, and caller identity.",
        category="phone",
        access_type="authorized_api",
        enabled=True,
        requires_api_key=True,
        is_free=False,
        implementation_status="implemented",
        limitations=[
            "Requires VONAGE_API_KEY + VONAGE_API_SECRET in Settings -> Credentials Vault."
        ],
        timeout=7.0,
        max_requests=1,
    )

    @property
    def metadata(self) -> ModuleMetadata:
        return self._metadata

    def is_configured(self) -> bool:
        return bool(
            os.environ.get("VONAGE_API_KEY", "").strip()
            and os.environ.get("VONAGE_API_SECRET", "").strip()
        )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        inv_id = (context or {}).get("investigation_id", "")
        e164, digits = _normalize_e164(target)
        if not digits:
            return []
        api_key = os.environ.get("VONAGE_API_KEY", "").strip()
        api_secret = os.environ.get("VONAGE_API_SECRET", "").strip()
        if not (api_key and api_secret):
            return [
                _make_phone_finding(
                    self,
                    target,
                    inv_id,
                    self.metadata.source_url,
                    FindingStatus.unknown,
                    SourceStatus.skipped,
                    "Vonage Number Insight skipped (BYOK key not configured)",
                    "Configure VONAGE_API_KEY + VONAGE_API_SECRET in Credentials Vault.",
                    Confidence.none,
                    {"phone": e164, "configured": False},
                )
            ]

        url = (
            f"https://api.nexmo.com/ni/standard/json?api_key={quote(api_key)}"
            f"&api_secret={quote(api_secret)}&number={quote(digits)}"
        )
        try:
            await validate_safe_url_async(url)
            async with create_safe_client(
                timeout=httpx.Timeout(self.metadata.timeout, connect=3.5),
                headers={"User-Agent": get_settings().user_agent, "Accept": "application/json"},
            ) as client:
                resp = await client.get(url)
            if resp.status_code == 200:
                js = resp.json()
                raw_cur = js.get("current_carrier")
                cur: dict[str, Any] = raw_cur if isinstance(raw_cur, dict) else {}
                raw_orig = js.get("original_carrier")
                orig: dict[str, Any] = raw_orig if isinstance(raw_orig, dict) else {}
                cur_name = str(cur.get("name") or "Unknown")
                orig_name = str(orig.get("name") or cur_name)
                net_type = str(cur.get("network_type") or "unknown")
                ported = str(js.get("ported") or "unknown")
                caller_name = str(js.get("caller_name") or "").strip()
                return [
                    _make_phone_finding(
                        self,
                        target,
                        inv_id,
                        "https://developer.vonage.com/en/number-insight/overview",
                        FindingStatus.found,
                        SourceStatus.succeeded,
                        f"Vonage Insight: {cur_name} ({net_type} · ported={ported})",
                        f"Current: {cur_name} | Original: {orig_name} | Ported: {ported}"
                        + (f" | Caller: {caller_name}" if caller_name else ""),
                        Confidence.high,
                        {
                            "phone": e164,
                            "country_name": js.get("country_name"),
                            "current_carrier": cur_name,
                            "original_carrier": orig_name,
                            "network_type": net_type,
                            "ported": ported,
                            "caller_name": caller_name or None,
                        },
                    )
                ]
            return [
                _make_phone_finding(
                    self,
                    target,
                    inv_id,
                    self.metadata.source_url,
                    FindingStatus.unknown,
                    SourceStatus.unavailable,
                    f"Vonage Number Insight returned HTTP {resp.status_code}",
                    "Check Vonage API credentials or quota.",
                    Confidence.none,
                    {"phone": e164, "status_code": resp.status_code},
                )
            ]
        except Exception as exc:
            return [
                _make_phone_finding(
                    self,
                    target,
                    inv_id,
                    self.metadata.source_url,
                    FindingStatus.unknown,
                    SourceStatus.unavailable,
                    "Vonage Number Insight unavailable",
                    f"{type(exc).__name__}: {str(exc)[:140]}",
                    Confidence.none,
                    {"phone": e164},
                )
            ]


class PhoneAbstractApiModule(OSINTModule):
    """Official AbstractAPI Phone Validation for live carrier, location, and line type verification."""

    _metadata = ModuleMetadata(
        id="phone.abstract_phone_verify",
        name="AbstractAPI Phone Validation & Carrier",
        version="1.0.0",
        supported_targets=[TargetType.phone],
        source_name="AbstractAPI Phone",
        source_url="https://phonevalidation.abstractapi.com/v1/",
        description="Queries official AbstractAPI Phone Validation (BYOK) for live validity, carrier, geographic location, and line type.",
        category="phone",
        access_type="authorized_api",
        enabled=True,
        requires_api_key=True,
        is_free=False,
        implementation_status="implemented",
        limitations=["Requires ABSTRACT_PHONE_API_KEY in Settings -> Credentials Vault."],
        timeout=6.5,
        max_requests=1,
    )

    @property
    def metadata(self) -> ModuleMetadata:
        return self._metadata

    def is_configured(self) -> bool:
        return bool(os.environ.get("ABSTRACT_PHONE_API_KEY", "").strip())

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        inv_id = (context or {}).get("investigation_id", "")
        e164, digits = _normalize_e164(target)
        if not digits:
            return []
        api_key = os.environ.get("ABSTRACT_PHONE_API_KEY", "").strip()
        if not api_key:
            return [
                _make_phone_finding(
                    self,
                    target,
                    inv_id,
                    self.metadata.source_url,
                    FindingStatus.unknown,
                    SourceStatus.skipped,
                    "AbstractAPI Phone skipped (BYOK key not configured)",
                    "Configure ABSTRACT_PHONE_API_KEY in Credentials Vault.",
                    Confidence.none,
                    {"phone": e164, "configured": False},
                )
            ]

        url = f"https://phonevalidation.abstractapi.com/v1/?api_key={quote(api_key)}&phone={quote(e164)}"
        try:
            await validate_safe_url_async(url)
            async with create_safe_client(
                timeout=httpx.Timeout(self.metadata.timeout, connect=3.5),
                headers={"User-Agent": get_settings().user_agent, "Accept": "application/json"},
            ) as client:
                resp = await client.get(url)
            if resp.status_code == 200:
                js = resp.json()
                valid = bool(js.get("valid", False))
                carrier = str(js.get("carrier") or "Unknown")
                line_type = str(js.get("type") or "unknown")
                loc = str(js.get("location") or "")
                raw_country = js.get("country")
                c_name = (
                    str(raw_country.get("name") or "")
                    if isinstance(raw_country, dict)
                    else str(raw_country or "")
                )
                return [
                    _make_phone_finding(
                        self,
                        target,
                        inv_id,
                        "https://www.abstractapi.com/api/phone-validation-api",
                        FindingStatus.found if valid else FindingStatus.not_found,
                        SourceStatus.succeeded if valid else SourceStatus.no_match,
                        f"AbstractAPI: {carrier} ({line_type} · {c_name or loc})",
                        f"Valid: {valid} | Carrier: {carrier} | Type: {line_type} | Location: {loc or c_name}",
                        Confidence.high,
                        {
                            "phone": e164,
                            "valid": valid,
                            "carrier": carrier,
                            "line_type": line_type,
                            "location": loc,
                            "country": c_name,
                        },
                    )
                ]
            return [
                _make_phone_finding(
                    self,
                    target,
                    inv_id,
                    self.metadata.source_url,
                    FindingStatus.unknown,
                    SourceStatus.unavailable,
                    f"AbstractAPI returned HTTP {resp.status_code}",
                    "Check ABSTRACT_PHONE_API_KEY quota or validity.",
                    Confidence.none,
                    {"phone": e164, "status_code": resp.status_code},
                )
            ]
        except Exception as exc:
            return [
                _make_phone_finding(
                    self,
                    target,
                    inv_id,
                    self.metadata.source_url,
                    FindingStatus.unknown,
                    SourceStatus.unavailable,
                    "AbstractAPI Phone unavailable",
                    f"{type(exc).__name__}: {str(exc)[:140]}",
                    Confidence.none,
                    {"phone": e164},
                )
            ]


class PhoneIpqsReputationModule(OSINTModule):
    """Official IPQualityScore Phone Reputation API for fraud score, VoIP/prepaid/active status & carrier."""

    _metadata = ModuleMetadata(
        id="phone.ipqs_phone_reputation",
        name="IPQualityScore Phone Fraud, VoIP & Carrier",
        version="1.0.0",
        supported_targets=[TargetType.phone],
        source_name="IPQualityScore Phone",
        source_url="https://www.ipqualityscore.com/api/json/phone",
        description="Queries official IPQualityScore Phone API (BYOK) for live fraud score, active/disconnected status, VoIP/prepaid detection, carrier, and city.",
        category="security",
        access_type="authorized_api",
        enabled=True,
        requires_api_key=True,
        is_free=False,
        implementation_status="implemented",
        limitations=["Requires IPQS_API_KEY in Settings -> Credentials Vault."],
        timeout=7.0,
        max_requests=1,
    )

    @property
    def metadata(self) -> ModuleMetadata:
        return self._metadata

    def is_configured(self) -> bool:
        return bool(os.environ.get("IPQS_API_KEY", "").strip())

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        inv_id = (context or {}).get("investigation_id", "")
        e164, digits = _normalize_e164(target)
        if not digits:
            return []
        api_key = os.environ.get("IPQS_API_KEY", "").strip()
        if not api_key:
            return [
                _make_phone_finding(
                    self,
                    target,
                    inv_id,
                    self.metadata.source_url,
                    FindingStatus.unknown,
                    SourceStatus.skipped,
                    "IPQualityScore Phone skipped (BYOK key not configured)",
                    "Configure IPQS_API_KEY in Credentials Vault for fraud score & VoIP/active status.",
                    Confidence.none,
                    {"phone": e164, "configured": False},
                )
            ]

        url = f"https://www.ipqualityscore.com/api/json/phone/{quote(api_key)}/{quote(digits)}"
        try:
            await validate_safe_url_async(url)
            async with create_safe_client(
                timeout=httpx.Timeout(self.metadata.timeout, connect=3.5),
                headers={"User-Agent": get_settings().user_agent, "Accept": "application/json"},
            ) as client:
                resp = await client.get(url)
            if resp.status_code == 200:
                js = resp.json()
                fraud = int(js.get("fraud_score") or 0)
                carrier = str(js.get("carrier") or "Unknown")
                voip = bool(js.get("VOIP", False))
                prepaid = bool(js.get("prepaid", False))
                active = bool(js.get("active", True))
                spammer = bool(js.get("spammer", False))
                name_val = str(js.get("name") or "").strip()
                city = str(js.get("city") or "")
                return [
                    _make_phone_finding(
                        self,
                        target,
                        inv_id,
                        "https://www.ipqualityscore.com/phone-number-validator",
                        FindingStatus.found,
                        SourceStatus.succeeded,
                        f"IPQS: Fraud {fraud}/100 · {carrier} ({'VoIP' if voip else 'Non-VoIP'})",
                        f"Active: {active} | VoIP: {voip} | Prepaid: {prepaid} | Spammer: {spammer}"
                        + (f" | Name: {name_val}" if name_val else "")
                        + (f" | City: {city}" if city else ""),
                        Confidence.high,
                        {
                            "phone": e164,
                            "fraud_score": fraud,
                            "carrier": carrier,
                            "voip": voip,
                            "prepaid": prepaid,
                            "active": active,
                            "spammer": spammer,
                            "name": name_val or None,
                            "city": city or None,
                            "line_type": js.get("line_type"),
                        },
                    )
                ]
            return [
                _make_phone_finding(
                    self,
                    target,
                    inv_id,
                    self.metadata.source_url,
                    FindingStatus.unknown,
                    SourceStatus.unavailable,
                    f"IPQualityScore returned HTTP {resp.status_code}",
                    "Check IPQS_API_KEY validity or daily quota.",
                    Confidence.none,
                    {"phone": e164, "status_code": resp.status_code},
                )
            ]
        except Exception as exc:
            return [
                _make_phone_finding(
                    self,
                    target,
                    inv_id,
                    self.metadata.source_url,
                    FindingStatus.unknown,
                    SourceStatus.unavailable,
                    "IPQualityScore Phone unavailable",
                    f"{type(exc).__name__}: {str(exc)[:140]}",
                    Confidence.none,
                    {"phone": e164},
                )
            ]


def get_telecom_byok_modules() -> list[OSINTModule]:
    """Return all 4 authorized BYOK telecom & Caller-ID modules."""
    return [
        PhoneTwilioLookupV2Module(),
        PhoneVonageNumberInsightModule(),
        PhoneAbstractApiModule(),
        PhoneIpqsReputationModule(),
    ]
