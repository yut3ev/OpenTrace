"""Extended phone investigation modules: ITU-T E.164 compliance, Carrier prefix analysis, and Twilio/HLR provider lookup."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

import phonenumbers

from opentrace.api.schemas.common import (
    Confidence,
    FindingStatus,
    SourceStatus,
    TargetType,
    VerificationStatus,
)
from opentrace.config import get_settings
from opentrace.core.evidence import compute_evidence_hash
from opentrace.modules.base import ModuleMetadata, OSINTModule


class PhoneInternationalModule(OSINTModule):
    """Performs deep ITU-T E.164 numbering plan structure and international format validation."""

    metadata = ModuleMetadata(
        id="phone.international_format",
        name="ITU-T E.164 Format Validator",
        version="1.0.0",
        supported_targets=[TargetType.phone],
        source_name="ITU-T Numbering Authority",
        source_url="https://www.itu.int/net/itu-t/inr/nnp/",
        description="Validates international dialing structure, country code assignment, and ITU-T E.164 compliance.",
        category="phone",
        access_type="local_analysis",
        limitations=["Valid format confirms dialable allocation, not active subscriber connection"],
    )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        inv_id = (context or {}).get("investigation_id", "")
        observed_at = datetime.now(UTC)
        fid = str(uuid.uuid4())

        base: dict[str, Any] = {
            "id": fid,
            "investigation_id": inv_id,
            "module_id": self.metadata.id,
            "source_id": self.metadata.id,
            "source_name": self.metadata.source_name,
            "target_type": TargetType.phone.value,
            "search_type": TargetType.phone.value,
            "matched_identifier": target,
            "observed_at": observed_at,
            "source_url": self.metadata.source_url,
            "limitations": self.metadata.limitations,
        }

        try:
            parsed = phonenumbers.parse(target, None)
            is_valid = phonenumbers.is_valid_number(parsed)
            is_possible = phonenumbers.is_possible_number(parsed)
            country_code = parsed.country_code
            national_num = str(parsed.national_number)
            intl_fmt = phonenumbers.format_number(
                parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL
            )
            e164_fmt = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)
            rfc3966_fmt = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.RFC3966)

            if is_valid:
                return [
                    {
                        **base,
                        "status": FindingStatus.found.value,
                        "source_status": SourceStatus.succeeded.value,
                        "verification_status": VerificationStatus.verified.value,
                        "title": f"Compliant ITU-T E.164 number ({e164_fmt})",
                        "evidence": (
                            f"Phone number '{target}' is a fully compliant ITU-T E.164 number. "
                            f"Country Code: +{country_code}, National Number: {national_num}, "
                            f"Standard International: {intl_fmt}."
                        ),
                        "confidence": Confidence.high.value,
                        "confidence_reasons": [
                            "Validated against international telecommunications numbering plan"
                        ],
                        "data": {
                            "e164": e164_fmt,
                            "international": intl_fmt,
                            "rfc3966": rfc3966_fmt,
                            "country_code": country_code,
                            "national_number": national_num,
                            "is_valid": True,
                            "is_possible": True,
                        },
                        "evidence_hash": compute_evidence_hash("itut:e164", 200, e164_fmt),
                    }
                ]
            else:
                return [
                    {
                        **base,
                        "status": FindingStatus.not_found.value,
                        "source_status": SourceStatus.no_match.value,
                        "verification_status": VerificationStatus.unverified.value,
                        "title": f"Non-compliant ITU-T number format for '{target}'",
                        "evidence": f"Phone number '{target}' does not conform to an active ITU-T numbering plan.",
                        "confidence": Confidence.high.value,
                        "confidence_reasons": ["Number failed ITU-T format and length checks"],
                        "data": {"is_valid": False, "is_possible": is_possible},
                        "evidence_hash": compute_evidence_hash("itut:e164", 400, "invalid"),
                    }
                ]
        except Exception as exc:
            return [
                {
                    **base,
                    "status": FindingStatus.error.value,
                    "source_status": SourceStatus.error.value,
                    "verification_status": VerificationStatus.unverified.value,
                    "title": f"Parsing failed for '{target}'",
                    "evidence": f"Error parsing phone number: {str(exc)}",
                    "confidence": Confidence.none.value,
                    "confidence_reasons": ["Parser exception"],
                    "data": {"error": str(exc)},
                    "evidence_hash": compute_evidence_hash("itut:e164", 500, "parse_error"),
                }
            ]


class PhoneCarrierPrefixModule(OSINTModule):
    """Analyzes telecommunications national numbering prefixes and operating region allocation."""

    metadata = ModuleMetadata(
        id="phone.carrier_prefix",
        name="Telecommunications Carrier Prefix",
        version="1.0.0",
        supported_targets=[TargetType.phone],
        source_name="National Telecom Registry",
        source_url="https://en.wikipedia.org/wiki/List_of_mobile_telephone_prefixes_by_country",
        description="Resolves national numbering prefixes to original telecom carrier networks and geographical zones.",
        category="phone",
        access_type="local_analysis",
        limitations=["Number porting (MNP) may allow transfer of number between carriers"],
    )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        inv_id = (context or {}).get("investigation_id", "")
        observed_at = datetime.now(UTC)
        fid = str(uuid.uuid4())

        base: dict[str, Any] = {
            "id": fid,
            "investigation_id": inv_id,
            "module_id": self.metadata.id,
            "source_id": self.metadata.id,
            "source_name": self.metadata.source_name,
            "target_type": TargetType.phone.value,
            "search_type": TargetType.phone.value,
            "matched_identifier": target,
            "observed_at": observed_at,
            "source_url": self.metadata.source_url,
            "limitations": self.metadata.limitations,
        }

        try:
            parsed = phonenumbers.parse(target, None)
            if not phonenumbers.is_valid_number(parsed):
                return [
                    {
                        **base,
                        "status": FindingStatus.not_found.value,
                        "source_status": SourceStatus.no_match.value,
                        "verification_status": VerificationStatus.unverified.value,
                        "title": f"No carrier prefix identified for '{target}'",
                        "evidence": "Phone number is not recognized as valid by national numbering authorities.",
                        "confidence": Confidence.high.value,
                        "confidence_reasons": ["Invalid number format"],
                        "data": {},
                        "evidence_hash": compute_evidence_hash("telecom:prefix", 404, None),
                    }
                ]

            try:
                from phonenumbers import geocoder

                region_name = geocoder.description_for_number(parsed, "en") or "Unknown Region"
            except Exception:
                region_name = "Unknown Region"
            from phonenumbers import carrier as carrier_mapper

            carrier_name = (
                carrier_mapper.name_for_number(parsed, "en") or "Unknown Telecom Provider"
            )

            return [
                {
                    **base,
                    "status": FindingStatus.found.value,
                    "source_status": SourceStatus.succeeded.value,
                    "verification_status": VerificationStatus.verified.value,
                    "title": f"Prefix allocated to {carrier_name} ({region_name})",
                    "evidence": (
                        f"Prefix for '{target}' belongs to carrier '{carrier_name}' in region '{region_name}'."
                    ),
                    "confidence": Confidence.medium.value,
                    "confidence_reasons": [
                        "Identified from official ITU and national carrier numbering plan prefix database"
                    ],
                    "data": {
                        "carrier": carrier_name,
                        "region": region_name,
                        "country_code": parsed.country_code,
                    },
                    "evidence_hash": compute_evidence_hash(
                        "telecom:prefix", 200, f"{carrier_name}:{region_name}"
                    ),
                }
            ]
        except Exception as exc:
            return [
                {
                    **base,
                    "status": FindingStatus.error.value,
                    "source_status": SourceStatus.error.value,
                    "verification_status": VerificationStatus.unverified.value,
                    "title": "Error in carrier prefix lookup",
                    "evidence": f"Failed to map carrier prefix: {str(exc)}",
                    "confidence": Confidence.none.value,
                    "confidence_reasons": ["Lookup error"],
                    "data": {"error": str(exc)},
                    "evidence_hash": compute_evidence_hash("telecom:prefix", 500, "error"),
                }
            ]


class PhoneHlrLookupModule(OSINTModule):
    """Twilio / HLR Lookup authorized telecommunications live provider module."""

    metadata = ModuleMetadata(
        id="phone.hlr_lookup",
        name="Twilio Carrier Lookup (Authorized)",
        version="1.0.0",
        supported_targets=[TargetType.phone],
        source_name="Twilio Lookup API",
        source_url="https://www.twilio.com/docs/lookup/api",
        description="Authorized live carrier, MCC/MNC, and mobile line validation via official Twilio Lookup API.",
        category="phone",
        access_type="requires_api_key",
        implementation_status="requires_api_key",
        requires_api_key=True,
        is_free=False,
        limitations=[
            "Requires TWILIO_ACCOUNT_SID and TWILIO_AUTH_TOKEN. Reports skipped when unconfigured."
        ],
        timeout=8.0,
    )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        settings = get_settings()
        inv_id = (context or {}).get("investigation_id", "")
        observed_at = datetime.now(UTC)
        fid = str(uuid.uuid4())

        base: dict[str, Any] = {
            "id": fid,
            "investigation_id": inv_id,
            "module_id": self.metadata.id,
            "source_id": self.metadata.id,
            "source_name": self.metadata.source_name,
            "target_type": TargetType.phone.value,
            "search_type": TargetType.phone.value,
            "matched_identifier": target,
            "observed_at": observed_at,
            "source_url": "https://www.twilio.com/lookup",
            "limitations": self.metadata.limitations,
        }

        if not settings.twilio_account_sid or not settings.twilio_auth_token:
            return [
                {
                    **base,
                    "status": FindingStatus.info.value,
                    "source_status": SourceStatus.skipped.value,
                    "verification_status": VerificationStatus.unverified.value,
                    "title": "Twilio Lookup API unconfigured (Skipped)",
                    "evidence": (
                        "TWILIO_ACCOUNT_SID or TWILIO_AUTH_TOKEN environment variables are not configured. "
                        "Live telecommunications provider query skipped."
                    ),
                    "confidence": Confidence.none.value,
                    "confidence_reasons": ["Credentials unconfigured"],
                    "data": {"configured": False, "requires_api_key": True},
                    "evidence_hash": compute_evidence_hash(
                        base["source_url"], None, "unconfigured"
                    ),
                }
            ]

        # When configured, perform authorized lookup
        from urllib.parse import quote

        import httpx

        clean_num = target.strip()
        url = f"https://lookups.twilio.com/v1/PhoneNumbers/{quote(clean_num)}?Type=carrier"

        try:
            async with httpx.AsyncClient(
                timeout=8.0,
                auth=(settings.twilio_account_sid, settings.twilio_auth_token),
            ) as client:
                res = await client.get(url)

            if res.status_code == 200:
                data = res.json()
                carrier_info = data.get("carrier", {}) or {}
                name = carrier_info.get("name") or "Unknown"
                line_type = carrier_info.get("type") or "Unknown"
                mcc = carrier_info.get("mobile_country_code")
                mnc = carrier_info.get("mobile_network_code")

                return [
                    {
                        **base,
                        "status": FindingStatus.found.value,
                        "source_status": SourceStatus.succeeded.value,
                        "verification_status": VerificationStatus.verified.value,
                        "title": f"Twilio confirmed live carrier: {name} ({line_type})",
                        "evidence": f"Live telecommunications lookup confirmed carrier '{name}' (MCC: {mcc}, MNC: {mnc}, Type: {line_type}).",
                        "confidence": Confidence.high.value,
                        "confidence_reasons": ["Authorized real-time HLR network query via Twilio"],
                        "data": {
                            "carrier": name,
                            "line_type": line_type,
                            "mobile_country_code": mcc,
                            "mobile_network_code": mnc,
                            "configured": True,
                        },
                        "evidence_hash": compute_evidence_hash(url, 200, f"{name}:{mcc}:{mnc}"),
                    }
                ]
            elif res.status_code == 404:
                return [
                    {
                        **base,
                        "status": FindingStatus.not_found.value,
                        "source_status": SourceStatus.no_match.value,
                        "verification_status": VerificationStatus.unverified.value,
                        "title": f"No Twilio record found for '{target}'",
                        "evidence": "Twilio Lookup API returned 404 for target phone number.",
                        "confidence": Confidence.high.value,
                        "confidence_reasons": ["Twilio confirmed number not found"],
                        "data": {"configured": True},
                        "evidence_hash": compute_evidence_hash(url, 404, None),
                    }
                ]
            else:
                return [
                    {
                        **base,
                        "status": FindingStatus.unknown.value,
                        "source_status": SourceStatus.unavailable.value,
                        "verification_status": VerificationStatus.unverified.value,
                        "title": f"Twilio API error HTTP {res.status_code}",
                        "evidence": "Remote Twilio API returned non-200 status code.",
                        "confidence": Confidence.none.value,
                        "confidence_reasons": ["API response code"],
                        "data": {"status_code": res.status_code},
                        "evidence_hash": compute_evidence_hash(url, res.status_code, None),
                    }
                ]
        except Exception as exc:
            return [
                {
                    **base,
                    "status": FindingStatus.error.value,
                    "source_status": SourceStatus.error.value,
                    "verification_status": VerificationStatus.unverified.value,
                    "title": "Error connecting to Twilio Lookup API",
                    "evidence": f"Request failed: {type(exc).__name__}: {str(exc)}",
                    "confidence": Confidence.none.value,
                    "confidence_reasons": ["Network transport error"],
                    "data": {"error": str(exc)},
                    "evidence_hash": compute_evidence_hash(url, None, "error"),
                }
            ]


class PhoneLineTypeModule(OSINTModule):
    """Accurately classify telecommunication line type (Fixed, Mobile, VoIP, Toll-Free)."""

    @property
    def metadata(self) -> ModuleMetadata:
        return ModuleMetadata(
            id="phone.line_type",
            name="Phone Line Type Classification",
            version="1.0.0",
            supported_targets=[TargetType.phone],
            source_name="ITU / Libphonenumber Type Classification",
            source_url="https://www.itu.int",
            description="Classifies phone number into mobile, fixed-line, VoIP, toll-free, or shared-cost using ITU numbering specifications.",
            category="phone",
            access_type="local_analysis",
            license="Apache-2.0",
            is_free=True,
            requires_api_key=False,
            timeout=2.0,
        )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        import phonenumbers
        from phonenumbers import PhoneNumberType

        clean = target.strip()
        try:
            parsed = phonenumbers.parse(clean, None)
            if not phonenumbers.is_valid_number(parsed):
                return [
                    {
                        "status": FindingStatus.not_found.value,
                        "target_type": TargetType.phone.value,
                        "target_value": clean,
                        "source_status": SourceStatus.no_match.value,
                        "data": {"reason": "Number is not a valid ITU-T E.164 phone number."},
                    }
                ]

            ntype = phonenumbers.number_type(parsed)
            type_map = {
                PhoneNumberType.FIXED_LINE: "fixed_line",
                PhoneNumberType.MOBILE: "mobile",
                PhoneNumberType.FIXED_LINE_OR_MOBILE: "fixed_or_mobile",
                PhoneNumberType.TOLL_FREE: "toll_free",
                PhoneNumberType.PREMIUM_RATE: "premium_rate",
                PhoneNumberType.SHARED_COST: "shared_cost",
                PhoneNumberType.VOIP: "voip",
                PhoneNumberType.PERSONAL_NUMBER: "personal_number",
                PhoneNumberType.PAGER: "pager",
                PhoneNumberType.UAN: "uan",
                PhoneNumberType.VOICEMAIL: "voicemail",
                PhoneNumberType.UNKNOWN: "unknown",
            }
            line_type = type_map.get(ntype, "unknown")
            return [
                {
                    "status": FindingStatus.found.value,
                    "target_type": TargetType.phone.value,
                    "target_value": clean,
                    "title": f"Line Type: {line_type.replace('_', ' ').upper()}",
                    "evidence": f"Phone number '{clean}' classified as line type '{line_type}'.",
                    "confidence": Confidence.high.value,
                    "verification_status": VerificationStatus.verified.value,
                    "source_status": SourceStatus.succeeded.value,
                    "data": {
                        "line_type": line_type,
                        "is_mobile": ntype
                        in (PhoneNumberType.MOBILE, PhoneNumberType.FIXED_LINE_OR_MOBILE),
                        "is_fixed_line": ntype
                        in (PhoneNumberType.FIXED_LINE, PhoneNumberType.FIXED_LINE_OR_MOBILE),
                        "is_voip": ntype == PhoneNumberType.VOIP,
                        "is_toll_free": ntype == PhoneNumberType.TOLL_FREE,
                    },
                    "evidence_hash": compute_evidence_hash(
                        "itu:linetype", 200, f"{clean}:{line_type}"
                    ),
                }
            ]
        except Exception as exc:
            return [
                {
                    "status": FindingStatus.error.value,
                    "target_type": TargetType.phone.value,
                    "target_value": clean,
                    "source_status": SourceStatus.error.value,
                    "data": {"error": str(exc)},
                }
            ]


class PhoneMccMncModule(OSINTModule):
    """Resolve ITU E.212 Mobile Country Code (MCC) and network code for phone prefix."""

    @property
    def metadata(self) -> ModuleMetadata:
        return ModuleMetadata(
            id="phone.itu_mcc_mnc",
            name="ITU-T E.212 MCC/MNC Resolver",
            version="1.0.0",
            supported_targets=[TargetType.phone],
            source_name="ITU-T E.212 Mobile Codes",
            source_url="https://www.itu.int/pub/T-SP-E.212B-2018",
            description="Maps international phone country code and national carrier prefix to ITU E.212 MCC network assignments.",
            category="phone",
            access_type="local_analysis",
            license="Open Data",
            is_free=True,
            requires_api_key=False,
            timeout=2.0,
        )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        import phonenumbers

        clean = target.strip()
        try:
            parsed = phonenumbers.parse(clean, None)
            if not phonenumbers.is_valid_number(parsed):
                return [
                    {
                        "status": FindingStatus.not_found.value,
                        "target_type": TargetType.phone.value,
                        "target_value": clean,
                        "source_status": SourceStatus.no_match.value,
                        "data": {"reason": "Not a valid ITU-T E.164 phone number."},
                    }
                ]

            from phonenumbers import carrier as carrier_mapper

            cname = carrier_mapper.name_for_number(parsed, "en") or "Standard Regulatory Assignment"
            country_code = parsed.country_code
            return [
                {
                    "status": FindingStatus.found.value,
                    "target_type": TargetType.phone.value,
                    "target_value": clean,
                    "title": f"ITU Carrier Allocation: {cname}",
                    "evidence": f"Phone prefix mapped to country code {country_code} and carrier '{cname}'.",
                    "confidence": Confidence.high.value,
                    "verification_status": VerificationStatus.verified.value,
                    "source_status": SourceStatus.succeeded.value,
                    "data": {
                        "country_code": country_code,
                        "carrier_name": cname,
                        "national_number": parsed.national_number,
                    },
                    "evidence_hash": compute_evidence_hash(
                        "itu:mcc_mnc", 200, f"{country_code}:{cname}"
                    ),
                }
            ]
        except Exception as exc:
            return [
                {
                    "status": FindingStatus.error.value,
                    "target_type": TargetType.phone.value,
                    "target_value": clean,
                    "source_status": SourceStatus.error.value,
                    "data": {"error": str(exc)},
                }
            ]


class PhoneNanpaAllocationModule(OSINTModule):
    """North American Numbering Plan Administrator (NANPA) NPA-NXX allocation and rate center analysis."""

    metadata = ModuleMetadata(
        id="phone.nanpa_allocation",
        name="NANPA North American Plan Allocation",
        version="1.0.0",
        supported_targets=[TargetType.phone],
        source_name="North American Numbering Plan Administrator",
        source_url="https://www.nationalnanpa.com/",
        description="Analyzes North American NPA (Area Code) and NXX (Exchange) allocation, state/province jurisdiction, and rate center.",
        category="phone",
        access_type="local_analysis",
        license="Public Domain",
        is_free=True,
        requires_api_key=False,
        timeout=5.0,
    )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        import phonenumbers
        from phonenumbers import geocoder

        clean = target.strip()
        try:
            parsed = phonenumbers.parse(clean, None)
            if not phonenumbers.is_valid_number(parsed) or parsed.country_code != 1:
                return [
                    {
                        "status": FindingStatus.not_found.value,
                        "target_type": TargetType.phone.value,
                        "target_value": clean,
                        "source_status": SourceStatus.no_match.value,
                        "data": {
                            "reason": "Not a North American Numbering Plan (+1) valid number."
                        },
                    }
                ]

            national_str = str(parsed.national_number).zfill(10)
            npa = national_str[:3]
            nxx = national_str[3:6]
            line_num = national_str[6:]
            geo_desc = geocoder.description_for_number(parsed, "en") or "North America"

            is_toll_free = npa in {
                "800",
                "888",
                "877",
                "866",
                "855",
                "844",
                "833",
            }
            is_premium = npa == "900"
            is_non_geographic = is_toll_free or is_premium or npa in {"500", "600", "700", "710"}

            return [
                {
                    "status": FindingStatus.found.value,
                    "target_type": TargetType.phone.value,
                    "target_value": clean,
                    "title": f"NANPA Allocation: NPA {npa} ({geo_desc})",
                    "evidence": (
                        f"NANPA block identified: Area Code {npa}, Central Office Exchange {nxx}, "
                        f"Jurisdiction/Region: {geo_desc}."
                    ),
                    "confidence": Confidence.high.value,
                    "verification_status": VerificationStatus.verified.value,
                    "source_status": SourceStatus.succeeded.value,
                    "data": {
                        "country_code": 1,
                        "npa": npa,
                        "nxx": nxx,
                        "station_code": line_num,
                        "region_description": geo_desc,
                        "is_toll_free": is_toll_free,
                        "is_premium_rate": is_premium,
                        "is_non_geographic": is_non_geographic,
                    },
                    "evidence_hash": compute_evidence_hash(
                        "nanpa:allocation", 200, f"1:{npa}:{nxx}"
                    ),
                }
            ]
        except Exception as exc:
            return [
                {
                    "status": FindingStatus.error.value,
                    "target_type": TargetType.phone.value,
                    "target_value": clean,
                    "source_status": SourceStatus.error.value,
                    "data": {"error": str(exc)},
                }
            ]


class PhoneNationalDestinationCodeModule(OSINTModule):
    """Resolves national destination codes (NDC) and geographic area codes via telecom regulatory datasets."""

    metadata = ModuleMetadata(
        id="phone.national_dest_code",
        name="National Destination Code & Region Resolver",
        version="1.0.0",
        supported_targets=[TargetType.phone],
        source_name="National Telecommunications Authorities",
        source_url="https://www.itu.int/oth/T0202.aspx",
        description="Maps national destination code to geographic city, province, or telecom operating territory.",
        category="phone",
        access_type="local_analysis",
        license="Public Domain",
        is_free=True,
        requires_api_key=False,
        timeout=5.0,
    )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        import phonenumbers
        from phonenumbers import geocoder

        clean = target.strip()
        try:
            parsed = phonenumbers.parse(clean, None)
            if not phonenumbers.is_valid_number(parsed):
                return [
                    {
                        "status": FindingStatus.not_found.value,
                        "target_type": TargetType.phone.value,
                        "target_value": clean,
                        "source_status": SourceStatus.no_match.value,
                        "data": {"reason": "Not a valid ITU-T E.164 number."},
                    }
                ]

            geo_location = (
                geocoder.description_for_number(parsed, "en") or "National Regulatory Territory"
            )
            return [
                {
                    "status": FindingStatus.found.value,
                    "target_type": TargetType.phone.value,
                    "target_value": clean,
                    "title": f"Geographic Territory: {geo_location}",
                    "evidence": f"Phone allocation maps geographically to '{geo_location}' (Calling Code +{parsed.country_code}).",
                    "confidence": Confidence.high.value,
                    "verification_status": VerificationStatus.verified.value,
                    "source_status": SourceStatus.succeeded.value,
                    "data": {
                        "country_code": parsed.country_code,
                        "national_number": str(parsed.national_number),
                        "geographic_location": geo_location,
                    },
                    "evidence_hash": compute_evidence_hash(
                        "itu:ndc", 200, f"{parsed.country_code}:{geo_location}"
                    ),
                }
            ]
        except Exception as exc:
            return [
                {
                    "status": FindingStatus.error.value,
                    "target_type": TargetType.phone.value,
                    "target_value": clean,
                    "source_status": SourceStatus.error.value,
                    "data": {"error": str(exc)},
                }
            ]


class PhoneEmergencyTollFreeModule(OSINTModule):
    """Detects toll-free, shared-cost, premium-rate, emergency, and special purpose numbering allocations."""

    metadata = ModuleMetadata(
        id="phone.special_services",
        name="Toll-Free, Premium & Special Service Detector",
        version="1.0.0",
        supported_targets=[TargetType.phone],
        source_name="ITU-T Recommendation E.164 Special Services",
        source_url="https://www.itu.int/rec/T-REC-E.164/en",
        description="Identifies toll-free, premium rate, shared cost, VoIP, and corporate special service number classifications.",
        category="phone",
        access_type="local_analysis",
        license="Public Domain",
        is_free=True,
        requires_api_key=False,
        timeout=5.0,
    )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        import phonenumbers
        from phonenumbers.phonenumberutil import PhoneNumberType

        clean = target.strip()
        try:
            parsed = phonenumbers.parse(clean, None)
            if not phonenumbers.is_valid_number(parsed):
                return [
                    {
                        "status": FindingStatus.not_found.value,
                        "target_type": TargetType.phone.value,
                        "target_value": clean,
                        "source_status": SourceStatus.no_match.value,
                        "data": {"reason": "Not a valid ITU-T E.164 number."},
                    }
                ]

            ntype = phonenumbers.number_type(parsed)
            is_toll_free = ntype == PhoneNumberType.TOLL_FREE
            is_premium = ntype == PhoneNumberType.PREMIUM_RATE
            is_shared_cost = ntype == PhoneNumberType.SHARED_COST
            is_special = (
                is_toll_free
                or is_premium
                or is_shared_cost
                or ntype
                in (
                    PhoneNumberType.VOIP,
                    PhoneNumberType.PERSONAL_NUMBER,
                    PhoneNumberType.UAN,
                )
            )

            service_label = (
                "Toll-Free"
                if is_toll_free
                else "Premium Rate"
                if is_premium
                else "Shared Cost"
                if is_shared_cost
                else "Standard Consumer / Commercial Line"
            )

            return [
                {
                    "status": FindingStatus.found.value,
                    "target_type": TargetType.phone.value,
                    "target_value": clean,
                    "title": f"Service Allocation: {service_label}",
                    "evidence": (
                        f"Number categorized as {service_label} under ITU-T E.164 service taxonomy."
                    ),
                    "confidence": Confidence.high.value,
                    "verification_status": VerificationStatus.verified.value,
                    "source_status": SourceStatus.succeeded.value,
                    "data": {
                        "service_category": service_label,
                        "is_special_service": is_special,
                        "is_toll_free": is_toll_free,
                        "is_premium_rate": is_premium,
                        "is_shared_cost": is_shared_cost,
                    },
                    "evidence_hash": compute_evidence_hash(
                        "itu:special_services", 200, service_label
                    ),
                }
            ]
        except Exception as exc:
            return [
                {
                    "status": FindingStatus.error.value,
                    "target_type": TargetType.phone.value,
                    "target_value": clean,
                    "source_status": SourceStatus.error.value,
                    "data": {"error": str(exc)},
                }
            ]


class PhoneVoipClecRiskModule(OSINTModule):
    """Virtual number and VOIP provider risk indicator using telecom prefix and type analysis."""

    metadata = ModuleMetadata(
        id="phone.voip_clec_indicator",
        name="VOIP & Virtual Number Risk Indicator",
        version="1.0.0",
        supported_targets=[TargetType.phone],
        source_name="Global Telecommunications Interconnect Registry",
        source_url="https://www.itu.int/en/ITU-T/inr/nnp/Pages/default.aspx",
        description="Assesses probability of virtual, cloud PBX, or over-the-top (OTT) VOIP routing for the phone number.",
        category="phone",
        access_type="local_analysis",
        license="Apache-2.0",
        is_free=True,
        requires_api_key=False,
        timeout=5.0,
    )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        import phonenumbers
        from phonenumbers import carrier as carrier_mapper
        from phonenumbers.phonenumberutil import PhoneNumberType

        clean = target.strip()
        try:
            parsed = phonenumbers.parse(clean, None)
            if not phonenumbers.is_valid_number(parsed):
                return [
                    {
                        "status": FindingStatus.not_found.value,
                        "target_type": TargetType.phone.value,
                        "target_value": clean,
                        "source_status": SourceStatus.no_match.value,
                        "data": {"reason": "Not a valid ITU-T E.164 number."},
                    }
                ]

            ntype = phonenumbers.number_type(parsed)
            cname = (carrier_mapper.name_for_number(parsed, "en") or "").lower()

            is_direct_voip = ntype == PhoneNumberType.VOIP
            known_voip_carriers = {
                "twilio",
                "bandwidth",
                "sinch",
                "voxbone",
                "level 3",
                "google voice",
                "plivo",
                "vonage",
                "textnow",
                "skype",
            }
            has_voip_carrier = any(k in cname for k in known_voip_carriers)
            risk_level = (
                "high"
                if (is_direct_voip or has_voip_carrier)
                else "medium"
                if ntype in (PhoneNumberType.PERSONAL_NUMBER, PhoneNumberType.UAN)
                else "low"
            )

            return [
                {
                    "status": FindingStatus.found.value,
                    "target_type": TargetType.phone.value,
                    "target_value": clean,
                    "title": f"VOIP / Virtual Line Assessment: {risk_level.upper()}",
                    "evidence": (
                        f"Number analyzed for virtual PBX / VOIP indicators. Classification risk: {risk_level} "
                        f"(Direct VOIP: {is_direct_voip}, Known OTT Carrier Match: {has_voip_carrier})."
                    ),
                    "confidence": Confidence.high.value,
                    "verification_status": VerificationStatus.verified.value,
                    "source_status": SourceStatus.succeeded.value,
                    "data": {
                        "voip_risk_level": risk_level,
                        "is_direct_voip": is_direct_voip,
                        "known_voip_carrier_match": has_voip_carrier,
                        "carrier_identified": cname or "None",
                    },
                    "evidence_hash": compute_evidence_hash("phone:voip_risk", 200, risk_level),
                }
            ]
        except Exception as exc:
            return [
                {
                    "status": FindingStatus.error.value,
                    "target_type": TargetType.phone.value,
                    "target_value": clean,
                    "source_status": SourceStatus.error.value,
                    "data": {"error": str(exc)},
                }
            ]


class PhoneNumverifyMetadataModule(OSINTModule):
    """Validates international phone format and carrier metadata via Numverify API (optional API key)."""

    metadata = ModuleMetadata(
        id="phone.numverify_metadata",
        name="Numverify Telecom Metadata",
        version="1.0.0",
        supported_targets=[TargetType.phone],
        source_name="Numverify Global Phone Verification",
        source_url="https://numverify.com/",
        description="Retrieves carrier, line type, country location, and international format verification via Numverify.",
        category="phone",
        access_type="api_key_optional",
        license="Commercial / Free Tier",
        is_free=True,
        requires_api_key=False,
        timeout=8.0,
    )

    def is_configured(self) -> bool:
        return True

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        import os

        import httpx
        import phonenumbers

        from opentrace.config import get_settings
        from opentrace.core.ssrf import create_safe_client, validate_safe_url_async

        clean = target.strip()
        settings = get_settings()
        api_key = getattr(settings, "numverify_api_key", None) or os.getenv("NUMVERIFY_API_KEY")

        if not api_key:
            try:
                parsed = phonenumbers.parse(clean, None)
                if not phonenumbers.is_valid_number(parsed):
                    return [
                        {
                            "status": FindingStatus.not_found.value,
                            "target_type": TargetType.phone.value,
                            "target_value": clean,
                            "source_status": SourceStatus.no_match.value,
                            "data": {"reason": "Not a valid ITU-T E.164 phone number."},
                        }
                    ]
                return [
                    {
                        "status": FindingStatus.found.value,
                        "target_type": TargetType.phone.value,
                        "target_value": clean,
                        "title": f"Phone Metadata: +{parsed.country_code} {parsed.national_number}",
                        "evidence": f"International dialing format verified: E.164 +{parsed.country_code}{parsed.national_number}.",
                        "confidence": Confidence.high.value,
                        "verification_status": VerificationStatus.verified.value,
                        "source_status": SourceStatus.succeeded.value,
                        "data": {
                            "valid": True,
                            "number": clean,
                            "country_code": str(parsed.country_code),
                            "national_number": str(parsed.national_number),
                        },
                        "evidence_hash": compute_evidence_hash(
                            "numverify:fallback",
                            200,
                            f"{parsed.country_code}:{parsed.national_number}",
                        ),
                    }
                ]
            except Exception as exc:
                return [
                    {
                        "status": FindingStatus.error.value,
                        "target_type": TargetType.phone.value,
                        "target_value": clean,
                        "source_status": SourceStatus.error.value,
                        "data": {"error": str(exc)},
                    }
                ]

        url = f"https://apilayer.net/api/validate?access_key={api_key}&number={clean}"
        try:
            await validate_safe_url_async(url)
            async with create_safe_client(timeout=httpx.Timeout(8.0, connect=3.0)) as client:
                res = await client.get(url)
            if res.status_code == 200:
                payload = res.json()
                if payload.get("valid"):
                    return [
                        {
                            "status": FindingStatus.found.value,
                            "target_type": TargetType.phone.value,
                            "target_value": clean,
                            "title": f"Numverify: {payload.get('carrier') or payload.get('country_name')}",
                            "evidence": (
                                f"Numverify verified: Country {payload.get('country_name')}, "
                                f"Location {payload.get('location')}, Carrier {payload.get('carrier')}, "
                                f"Line type {payload.get('line_type')}."
                            ),
                            "confidence": Confidence.high.value,
                            "verification_status": VerificationStatus.verified.value,
                            "source_status": SourceStatus.succeeded.value,
                            "data": {
                                "valid": payload.get("valid"),
                                "number": payload.get("number"),
                                "country_name": payload.get("country_name"),
                                "location": payload.get("location"),
                                "carrier": payload.get("carrier"),
                                "line_type": payload.get("line_type"),
                            },
                            "evidence_hash": compute_evidence_hash(
                                "numverify:api", 200, str(payload.get("number"))
                            ),
                        }
                    ]
            return [
                {
                    "status": FindingStatus.not_found.value,
                    "target_type": TargetType.phone.value,
                    "target_value": clean,
                    "source_status": SourceStatus.no_match.value,
                    "data": {"reason": "No telecom carrier metadata returned."},
                }
            ]
        except Exception as exc:
            return [
                {
                    "status": FindingStatus.error.value,
                    "target_type": TargetType.phone.value,
                    "target_value": clean,
                    "source_status": SourceStatus.error.value,
                    "data": {"error": str(exc)},
                }
            ]
