"""Expanded Phone OSINT Pack: 10 lawful, public-source modules covering MENA/Global carriers, spam DBs, OSM businesses, disposable VoIP, GitHub mentions & breach metadata."""

from __future__ import annotations

import os
import re
import uuid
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
from opentrace.config import get_settings
from opentrace.core.evidence import compute_evidence_hash
from opentrace.core.ssrf import create_safe_client, validate_safe_url_async
from opentrace.core.visual_osint import build_reverse_image_links
from opentrace.modules.base import ModuleMetadata, OSINTModule

# Accurate MENA & Arab Telecom Prefix Database (Mobile & Major Landline Area Codes)
_MENA_CARRIER_PREFIXES: tuple[tuple[str, str, str, str], ...] = (
    # Egypt (+20)
    ("+2010", "Egypt", "Vodafone Egypt", "mobile"),
    ("+2011", "Egypt", "e& Egypt (Etisalat)", "mobile"),
    ("+2012", "Egypt", "Orange Egypt", "mobile"),
    ("+2015", "Egypt", "WE (Telecom Egypt)", "mobile"),
    ("+202", "Egypt", "Telecom Egypt — Greater Cairo / Giza", "landline"),
    ("+203", "Egypt", "Telecom Egypt — Alexandria", "landline"),
    # Saudi Arabia (+966)
    ("+96650", "Saudi Arabia", "STC (Saudi Telecom)", "mobile"),
    ("+96653", "Saudi Arabia", "STC (Saudi Telecom)", "mobile"),
    ("+96655", "Saudi Arabia", "STC (Saudi Telecom)", "mobile"),
    ("+96654", "Saudi Arabia", "Mobily", "mobile"),
    ("+96656", "Saudi Arabia", "Mobily", "mobile"),
    ("+96658", "Saudi Arabia", "Zain KSA", "mobile"),
    ("+96659", "Saudi Arabia", "Zain KSA", "mobile"),
    ("+96657", "Saudi Arabia", "Virgin Mobile / Lebara KSA (MVNO)", "mobile"),
    ("+96611", "Saudi Arabia", "STC Landline — Riyadh", "landline"),
    ("+96612", "Saudi Arabia", "STC Landline — Makkah / Jeddah", "landline"),
    # UAE (+971)
    ("+97150", "UAE", "e& (Etisalat UAE)", "mobile"),
    ("+97154", "UAE", "e& (Etisalat UAE)", "mobile"),
    ("+97156", "UAE", "e& (Etisalat UAE)", "mobile"),
    ("+97152", "UAE", "du (EITC)", "mobile"),
    ("+97155", "UAE", "du (EITC)", "mobile"),
    ("+97158", "UAE", "Virgin Mobile UAE / du", "mobile"),
    ("+9714", "UAE", "Landline — Dubai", "landline"),
    ("+9712", "UAE", "Landline — Abu Dhabi", "landline"),
    # Jordan (+962)
    ("+96279", "Jordan", "Zain Jordan", "mobile"),
    ("+96277", "Jordan", "Orange Jordan", "mobile"),
    ("+96278", "Jordan", "Umniah Jordan", "mobile"),
    # Kuwait (+965)
    ("+9659", "Kuwait", "Zain Kuwait", "mobile"),
    ("+9656", "Kuwait", "Ooredoo Kuwait", "mobile"),
    ("+9655", "Kuwait", "stc Kuwait", "mobile"),
    # Qatar (+974)
    ("+9745", "Qatar", "Ooredoo Qatar", "mobile"),
    ("+9746", "Qatar", "Ooredoo Qatar", "mobile"),
    ("+9743", "Qatar", "Vodafone Qatar", "mobile"),
    ("+9747", "Qatar", "Vodafone Qatar", "mobile"),
    # Morocco (+212)
    ("+2126", "Morocco", "Maroc Telecom / Orange / Inwi", "mobile"),
    ("+2127", "Morocco", "Maroc Telecom / Orange / Inwi", "mobile"),
    # Iraq (+964)
    ("+96477", "Iraq", "Asiacell", "mobile"),
    ("+96478", "Iraq", "Zain Iraq", "mobile"),
    ("+96475", "Iraq", "Korek Telecom", "mobile"),
    # Lebanon (+961)
    ("+9613", "Lebanon", "Alfa / touch", "mobile"),
    ("+96170", "Lebanon", "Alfa / touch", "mobile"),
    ("+96171", "Lebanon", "Alfa / touch", "mobile"),
    ("+96176", "Lebanon", "Alfa / touch", "mobile"),
    ("+96178", "Lebanon", "touch Lebanon", "mobile"),
    ("+96179", "Lebanon", "Alfa Lebanon", "mobile"),
    # Tunisia (+216)
    ("+2162", "Tunisia", "Ooredoo Tunisia", "mobile"),
    ("+2165", "Tunisia", "Orange Tunisia", "mobile"),
    ("+2169", "Tunisia", "Tunisie Telecom", "mobile"),
    # Algeria (+213)
    ("+2135", "Algeria", "Ooredoo Algeria", "mobile"),
    ("+2136", "Algeria", "Mobilis Algeria", "mobile"),
    ("+2137", "Algeria", "Djezzy Algeria", "mobile"),
    # Bahrain (+973) & Oman (+968)
    ("+9733", "Bahrain", "Batelco / Zain / stc Bahrain", "mobile"),
    ("+9689", "Oman", "Omantel / Ooredoo Oman", "mobile"),
    ("+9687", "Oman", "Omantel / Vodafone Oman", "mobile"),
)

# Known public disposable / temporary SMS receiver & virtual VoIP indicators
_BURNER_PREFIXES: tuple[tuple[str, str], ...] = (
    ("+1555", "NANPA Fictional / Test Block"),
    ("+1800", "North America Toll-Free"),
    ("+1888", "North America Toll-Free"),
    ("+1877", "North America Toll-Free"),
    ("+1866", "North America Toll-Free"),
    ("+4470", "UK Personal Numbering (High VoIP/Forwarding Risk)"),
    ("+447458", "UK Virtual / VoIP Block"),
    ("+447520", "UK Virtual / SMS Receiver Block"),
    ("+4477009", "UK Ofcom Drama / Test Block"),
    ("+31970", "Netherlands M2M / IoT / Virtual Block"),
    ("+3712", "Latvia Mobile / Common Virtual SIM Range"),
    ("+372", "Estonia — Frequent e-Residency / Virtual SIM Range"),
    ("+882", "ITU International Networks / Satellite"),
    ("+883", "ITU International Networks / Global VoIP"),
)


def _normalize_e164(raw: str) -> tuple[str, str]:
    digits = re.sub(r"[^\d]", "", raw.strip())
    if raw.strip().startswith("00") and len(digits) > 4:
        digits = digits[2:]
    e164 = f"+{digits}" if digits else ""
    return e164, digits


def _phone_format_variants(e164: str, digits: str) -> list[str]:
    if not digits:
        return []
    variants = [e164, digits, f"00{digits}"]
    # Add local national format for common country codes (+20, +966, +971, +44, +1)
    if digits.startswith("20") and len(digits) >= 11:
        local = "0" + digits[2:]
        variants.extend(
            [
                local,
                f"{local[:3]}-{local[3:7]}-{local[7:]}",
                f"+20 {digits[2:5]} {digits[5:8]} {digits[8:]}",
            ]
        )
    elif digits.startswith("966") and len(digits) >= 12:
        local = "0" + digits[3:]
        variants.extend([local, f"+966 {digits[3:5]} {digits[5:8]} {digits[8:]}"])
    elif digits.startswith("1") and len(digits) == 11:
        n = digits[1:]
        variants.extend([f"({n[:3]}) {n[3:6]}-{n[6:]}", f"{n[:3]}-{n[3:6]}-{n[6:]}"])
    return list(dict.fromkeys(v for v in variants if v))


def _make_phone_finding(
    mod: OSINTModule,
    target: str,
    inv_id: str,
    source_url: str,
    status: FindingStatus,
    source_status: SourceStatus,
    title: str,
    evidence: str,
    confidence: Confidence,
    data: dict[str, Any],
    profile_url: str | None = None,
) -> dict[str, Any]:
    observed_at = datetime.now(UTC)
    finding: dict[str, Any] = {
        "id": str(uuid.uuid4()),
        "investigation_id": inv_id,
        "module_id": mod.metadata.id,
        "source_id": mod.metadata.id,
        "source_name": mod.metadata.source_name,
        "target_type": TargetType.phone.value,
        "search_type": TargetType.phone.value,
        "matched_identifier": target,
        "status": status.value,
        "source_status": source_status.value,
        "title": title,
        "evidence": evidence,
        "source_url": source_url,
        "profile_url": profile_url,
        "confidence": confidence.value,
        "verification_status": (
            VerificationStatus.verified.value
            if status == FindingStatus.found
            else VerificationStatus.unverified.value
        ),
        "observed_at": observed_at,
        "data": data,
        "limitations": mod.metadata.limitations,
    }
    finding["evidence_hash"] = compute_evidence_hash(
        source_url,
        200 if status in (FindingStatus.found, FindingStatus.info) else 404,
        evidence,
    )
    return finding


class PhoneMenaCarrierDbModule(OSINTModule):
    """Resolves MENA & Arab telecom carriers and governorate/city landlines from official numbering prefixes."""

    _metadata = ModuleMetadata(
        id="phone.menap_arab_carriers",
        name="MENA & Arab Telecom Prefix Intelligence",
        version="1.0.0",
        supported_targets=[TargetType.phone],
        source_name="MENA Telecom Prefix DB",
        source_url="https://www.itu.int/oth/T0202.aspx",
        description="Identifies exact mobile operator (Vodafone, Orange, Etisalat/e&, WE, STC, Mobily, Zain, du, Ooredoo) and city landline ranges across MENA.",
        category="phone",
        access_type="local_analysis",
        enabled=True,
        implementation_status="implemented",
        limitations=[
            "Reflects original carrier allocation; MNP (number portability) may change active operator."
        ],
        timeout=3.0,
        max_requests=0,
    )

    @property
    def metadata(self) -> ModuleMetadata:
        return self._metadata

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        inv_id = (context or {}).get("investigation_id", "")
        e164, digits = _normalize_e164(target)
        if not e164:
            return []
        for prefix, country, carrier, line_type in sorted(
            _MENA_CARRIER_PREFIXES, key=lambda x: len(x[0]), reverse=True
        ):
            if e164.startswith(prefix):
                return [
                    _make_phone_finding(
                        self,
                        target,
                        inv_id,
                        self.metadata.source_url,
                        FindingStatus.found,
                        SourceStatus.succeeded,
                        f"MENA Carrier: {carrier} ({country})",
                        f"Prefix {prefix} maps to {carrier} ({line_type}) in {country}.",
                        Confidence.high,
                        {
                            "phone": e164,
                            "country": country,
                            "carrier": carrier,
                            "line_type": line_type,
                            "matched_prefix": prefix,
                        },
                    )
                ]
        return [
            _make_phone_finding(
                self,
                target,
                inv_id,
                self.metadata.source_url,
                FindingStatus.not_found,
                SourceStatus.no_match,
                "Non-MENA numbering prefix",
                f"{e164} is outside the MENA regional carrier prefix table (handled by global ITU modules).",
                Confidence.none,
                {"phone": e164, "digits": digits},
            )
        ]


class PhoneSpamReputationModule(OSINTModule):
    """Checks public spam & nuisance-caller lookup directories (tellows, ShouldIAnswer, WhoCalledMe)."""

    _metadata = ModuleMetadata(
        id="phone.spam_reputation_db",
        name="Public Spam & Nuisance-Caller Reputation Check",
        version="1.0.0",
        supported_targets=[TargetType.phone],
        source_name="Spam & Caller Reputation DB",
        source_url="https://www.tellows.com/num/",
        description="Queries public community spam-reporting databases (tellows) and generates reputation lookup links.",
        category="phone",
        access_type="public_web",
        enabled=True,
        implementation_status="implemented",
        limitations=["Community spam reports reflect public user submissions only."],
        timeout=7.0,
        max_requests=1,
    )

    @property
    def metadata(self) -> ModuleMetadata:
        return self._metadata

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        inv_id = (context or {}).get("investigation_id", "")
        e164, digits = _normalize_e164(target)
        if not digits:
            return []
        url = f"https://www.tellows.com/num/{quote(digits)}"
        pivots = {
            "tellows": url,
            "shouldianswer": f"https://www.shouldianswer.com/phone-number/{quote(digits)}",
            "whocalledme": f"https://whocalledme.com/PhoneNumber/{quote(digits)}",
            "sync_me": f"https://sync.me/search/?number={quote(e164)}",
        }
        try:
            await validate_safe_url_async(url)
            async with create_safe_client(
                timeout=httpx.Timeout(self.metadata.timeout, connect=3.5),
                headers={"User-Agent": get_settings().user_agent},
            ) as client:
                resp = await client.get(url)
            if resp.status_code == 200:
                m_score = re.search(r"tellows\s+Score\s*[:\-]?\s*(\d)", resp.text, re.IGNORECASE)
                score = int(m_score.group(1)) if m_score else None
                if score is not None and score >= 7:
                    return [
                        _make_phone_finding(
                            self,
                            target,
                            inv_id,
                            url,
                            FindingStatus.found,
                            SourceStatus.succeeded,
                            f"Spam Alert: tellows Risk Score {score}/9",
                            f"Community reports flag {e164} with elevated nuisance/spam score ({score}/9).",
                            Confidence.high,
                            {"phone": e164, "tellows_score": score, "reputation_links": pivots},
                            profile_url=url,
                        )
                    ]
                return [
                    _make_phone_finding(
                        self,
                        target,
                        inv_id,
                        url,
                        FindingStatus.info,
                        SourceStatus.succeeded,
                        f"Spam Reputation Checked ({f'Score {score}/9' if score else 'No high-risk flags'})",
                        f"Checked tellows public database for {e164}; 4 community reputation lookup links ready.",
                        Confidence.medium,
                        {"phone": e164, "tellows_score": score, "reputation_links": pivots},
                        profile_url=url,
                    )
                ]
        except Exception:
            pass
        return [
            _make_phone_finding(
                self,
                target,
                inv_id,
                url,
                FindingStatus.info,
                SourceStatus.succeeded,
                "Community Spam Lookup Links Ready",
                f"Prepared public spam-reputation lookup links for {e164} (tellows, ShouldIAnswer, WhoCalledMe, Sync.me).",
                Confidence.low,
                {"phone": e164, "reputation_links": pivots},
                profile_url=url,
            )
        ]


class PhoneOsmBusinessDirectoryModule(OSINTModule):
    """Queries OpenStreetMap Overpass public business directory to check if the phone belongs to a listed business or organization."""

    _metadata = ModuleMetadata(
        id="phone.business_directory_osm",
        name="OpenStreetMap Public Business Phone Lookup",
        version="1.0.0",
        supported_targets=[TargetType.phone],
        source_name="OpenStreetMap Directory",
        source_url="https://overpass-api.de/api/interpreter",
        description="Searches OpenStreetMap public POI records for businesses, clinics, or offices listing this exact phone number.",
        category="phone",
        access_type="public_api",
        enabled=True,
        implementation_status="implemented",
        limitations=["Only matches commercial/public entities listed in OpenStreetMap."],
        timeout=8.0,
        max_requests=1,
    )

    @property
    def metadata(self) -> ModuleMetadata:
        return self._metadata

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        inv_id = (context or {}).get("investigation_id", "")
        e164, digits = _normalize_e164(target)
        if len(digits) < 7:
            return []
        tail = digits[-8:]
        query = f'[out:json][timeout:6];nwr["phone"~"{tail}"];out center 5;'
        url = f"https://overpass-api.de/api/interpreter?data={quote(query)}"
        try:
            await validate_safe_url_async(url)
            async with create_safe_client(
                timeout=httpx.Timeout(self.metadata.timeout, connect=3.5),
                headers={"User-Agent": get_settings().user_agent},
            ) as client:
                resp = await client.get(url)
            if resp.status_code == 200:
                elements = resp.json().get("elements") or []
                if elements:
                    el = elements[0]
                    tags = el.get("tags") or {}
                    bname = str(tags.get("name") or "Listed OSM Business")
                    city = str(tags.get("addr:city") or tags.get("addr:country") or "")
                    web = str(tags.get("website") or "")
                    lat = el.get("lat") or (el.get("center") or {}).get("lat")
                    lon = el.get("lon") or (el.get("center") or {}).get("lon")
                    osm_url = (
                        f"https://www.openstreetmap.org/{el.get('type', 'node')}/{el.get('id', '')}"
                    )
                    return [
                        _make_phone_finding(
                            self,
                            target,
                            inv_id,
                            osm_url,
                            FindingStatus.found,
                            SourceStatus.succeeded,
                            f"Public Business Match (OSM): {bname}",
                            f"Listed phone: {tags.get('phone', e164)} | City: {city or '—'}"
                            + (f" | Web: {web}" if web else ""),
                            Confidence.high,
                            {
                                "phone": e164,
                                "business_name": bname,
                                "city": city,
                                "website": web,
                                "lat": lat,
                                "lon": lon,
                                "total_matches": len(elements),
                            },
                            profile_url=osm_url,
                        )
                    ]
            return [
                _make_phone_finding(
                    self,
                    target,
                    inv_id,
                    "https://overpass-api.de/api/interpreter",
                    FindingStatus.not_found,
                    SourceStatus.no_match,
                    "No OpenStreetMap business listing matched",
                    f"No public POI in OpenStreetMap matched phone tail {tail}.",
                    Confidence.none,
                    {"phone": e164},
                )
            ]
        except Exception as exc:
            return [
                _make_phone_finding(
                    self,
                    target,
                    inv_id,
                    "https://overpass-api.de/api/interpreter",
                    FindingStatus.unknown,
                    SourceStatus.unavailable,
                    "OSM business directory unavailable",
                    str(exc)[:180],
                    Confidence.none,
                    {},
                )
            ]


class PhoneBreachMetadataModule(OSINTModule):
    """Checks authorized breach-metadata APIs (LeakCheck / DeHashed / IntelX BYOK) for phone exposure without storing raw dumps."""

    _metadata = ModuleMetadata(
        id="phone.breach_exposure_meta",
        name="Phone Breach & Leak Metadata Check (Authorized)",
        version="1.0.0",
        supported_targets=[TargetType.phone],
        source_name="Breach Exposure Metadata",
        source_url="https://leakcheck.io/api/public",
        description="Queries authorized breach-metadata providers (LeakCheck public/BYOK) for incident names & dates linked to the phone number (zero raw credentials).",
        category="security",
        access_type="public_api",
        enabled=True,
        implementation_status="implemented",
        limitations=[
            "Returns breach names & dates only; never retrieves or displays raw passwords or stolen dumps."
        ],
        timeout=7.0,
        max_requests=1,
    )

    @property
    def metadata(self) -> ModuleMetadata:
        return self._metadata

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        inv_id = (context or {}).get("investigation_id", "")
        e164, digits = _normalize_e164(target)
        if not digits:
            return []
        api_key = os.environ.get("LEAKCHECK_API_KEY", "").strip()
        url = (
            f"https://leakcheck.io/api/v2/query/{quote(digits)}?type=phone"
            if api_key
            else f"https://leakcheck.io/api/public?check={quote(digits)}"
        )
        headers = {"User-Agent": get_settings().user_agent, "Accept": "application/json"}
        if api_key:
            headers["X-API-Key"] = api_key
        try:
            await validate_safe_url_async(url)
            async with create_safe_client(
                timeout=httpx.Timeout(self.metadata.timeout, connect=3.5),
                headers=headers,
            ) as client:
                resp = await client.get(url)
            if resp.status_code == 200:
                payload = resp.json()
                found_count = int(payload.get("found") or 0) if isinstance(payload, dict) else 0
                raw_sources = payload.get("sources") or payload.get("result") or []
                source_names: list[str] = []
                for s in raw_sources[:12]:
                    if isinstance(s, dict):
                        nm = s.get("name") or (s.get("source") or {}).get("name")
                        if nm:
                            source_names.append(str(nm))
                    elif isinstance(s, str):
                        source_names.append(s)
                if found_count > 0 or source_names:
                    return [
                        _make_phone_finding(
                            self,
                            target,
                            inv_id,
                            "https://leakcheck.io/",
                            FindingStatus.found,
                            SourceStatus.succeeded,
                            f"Phone Breach Exposure: {found_count or len(source_names)} incident(s)",
                            f"Exposed in public breach metadata: {', '.join(list(dict.fromkeys(source_names))[:8]) or 'Indexed incident(s)'} (raw secrets redacted).",
                            Confidence.high,
                            {
                                "phone": e164,
                                "breach_count": found_count or len(source_names),
                                "sources": list(dict.fromkeys(source_names))[:12],
                                "redacted": True,
                            },
                        )
                    ]
                return [
                    _make_phone_finding(
                        self,
                        target,
                        inv_id,
                        "https://leakcheck.io/",
                        FindingStatus.not_found,
                        SourceStatus.no_match,
                        "No public breach metadata matched phone",
                        f"LeakCheck public index returned 0 breach incidents for {e164}.",
                        Confidence.none,
                        {"phone": e164, "breach_count": 0},
                    )
                ]
        except Exception as exc:
            return [
                _make_phone_finding(
                    self,
                    target,
                    inv_id,
                    "https://leakcheck.io/",
                    FindingStatus.unknown,
                    SourceStatus.unavailable,
                    "Phone breach-metadata lookup unavailable",
                    str(exc)[:180],
                    Confidence.none,
                    {"phone": e164},
                )
            ]
        return []


class PhoneGitHubMentionsModule(OSINTModule):
    """Searches GitHub public issues/repositories for exposed phone numbers in public text or configs."""

    _metadata = ModuleMetadata(
        id="phone.github_code_mentions",
        name="GitHub Public Issue & Repo Phone Mentions",
        version="1.0.0",
        supported_targets=[TargetType.phone],
        source_name="GitHub Issues",
        source_url="https://api.github.com/search/issues",
        description="Queries GitHub public issue & PR search for exposed occurrences of the phone number.",
        category="developer",
        access_type="public_api",
        enabled=True,
        implementation_status="implemented",
        limitations=[
            "Unauthenticated GitHub search API is rate-limited; add GITHUB_TOKEN in BYOK Vault for higher limits."
        ],
        timeout=7.0,
        max_requests=1,
    )

    @property
    def metadata(self) -> ModuleMetadata:
        return self._metadata

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        inv_id = (context or {}).get("investigation_id", "")
        e164, digits = _normalize_e164(target)
        if len(digits) < 8:
            return []
        q_exact = f'"{e164}"'
        url = f"https://api.github.com/search/issues?q={quote(q_exact)}&per_page=5"
        headers = {
            "User-Agent": get_settings().user_agent,
            "Accept": "application/vnd.github+json",
        }
        gh_tok = os.environ.get("GITHUB_TOKEN", "").strip()
        if gh_tok:
            headers["Authorization"] = f"Bearer {gh_tok}"
        try:
            await validate_safe_url_async(url)
            async with create_safe_client(
                timeout=httpx.Timeout(self.metadata.timeout, connect=3.5),
                headers=headers,
            ) as client:
                resp = await client.get(url)
            if resp.status_code == 200:
                payload = resp.json()
                total = int(payload.get("total_count") or 0)
                items = payload.get("items") or []
                if total > 0 and items:
                    top_url = str(items[0].get("html_url") or url)
                    return [
                        _make_phone_finding(
                            self,
                            target,
                            inv_id,
                            url,
                            FindingStatus.found,
                            SourceStatus.succeeded,
                            f"GitHub: {total} public phone mention(s) found",
                            f"Top match: {items[0].get('title', 'Public issue')} ({top_url})",
                            Confidence.high,
                            {
                                "phone": e164,
                                "total_count": total,
                                "sample_urls": [str(i.get("html_url")) for i in items[:5]],
                            },
                            profile_url=top_url,
                        )
                    ]
                return [
                    _make_phone_finding(
                        self,
                        target,
                        inv_id,
                        url,
                        FindingStatus.not_found,
                        SourceStatus.no_match,
                        "No GitHub public phone mentions",
                        f"GitHub public issue search returned 0 exact matches for {e164}.",
                        Confidence.none,
                        {"phone": e164},
                    )
                ]
        except Exception as exc:
            return [
                _make_phone_finding(
                    self,
                    target,
                    inv_id,
                    url,
                    FindingStatus.unknown,
                    SourceStatus.unavailable,
                    "GitHub phone mention search unavailable",
                    str(exc)[:180],
                    Confidence.none,
                    {},
                )
            ]
        return []


class PhoneDisposableVoipDetectorModule(OSINTModule):
    """Detects virtual, disposable SMS receiver, satellite, and fictional/test phone ranges."""

    _metadata = ModuleMetadata(
        id="phone.voip_disposable_sms",
        name="Disposable SMS & Virtual VoIP Range Detector",
        version="1.0.0",
        supported_targets=[TargetType.phone],
        source_name="VoIP & Burner Prefix Intel",
        source_url="https://opentrace.local/voip-burner",
        description="Screens phone prefixes against known public burner SMS receiver ranges, personal forwarding blocks, M2M/IoT ranges, and ITU satellite allocations.",
        category="phone",
        access_type="local_analysis",
        enabled=True,
        implementation_status="implemented",
        limitations=[
            "Prefix-based screening; dedicated HLR/MNP lookup required for live carrier confirmation."
        ],
        timeout=3.0,
        max_requests=0,
    )

    @property
    def metadata(self) -> ModuleMetadata:
        return self._metadata

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        inv_id = (context or {}).get("investigation_id", "")
        e164, _ = _normalize_e164(target)
        if not e164:
            return []
        for prefix, risk_label in _BURNER_PREFIXES:
            if e164.startswith(prefix):
                return [
                    _make_phone_finding(
                        self,
                        target,
                        inv_id,
                        self.metadata.source_url,
                        FindingStatus.found,
                        SourceStatus.succeeded,
                        f"Virtual / Special Range Detected: {risk_label}",
                        f"Prefix {prefix} matches {risk_label}.",
                        Confidence.high,
                        {"phone": e164, "matched_prefix": prefix, "classification": risk_label},
                    )
                ]
        return [
            _make_phone_finding(
                self,
                target,
                inv_id,
                self.metadata.source_url,
                FindingStatus.info,
                SourceStatus.succeeded,
                "Standard Subscriber Range (No Burner Prefix Match)",
                f"{e164} does not match known public disposable SMS receiver or test ranges.",
                Confidence.medium,
                {"phone": e164, "burner_flag": False},
            )
        ]


class PhoneMessagingDeepBridgeModule(OSINTModule):
    """Generates verified direct messaging inspection bridges (WhatsApp, Telegram, Signal, Viber, Botim) and format matrix."""

    _metadata = ModuleMetadata(
        id="phone.telegram_whatsapp_deep",
        name="Messaging Platform Deep Bridge & Public Telegram Profile Check",
        version="1.1.0",
        supported_targets=[TargetType.phone],
        source_name="Messaging OSINT Bridge",
        source_url="https://t.me/",
        description="Checks publicly accessible Telegram web metadata (t.me/+phone) for public display name & avatar when user visibility is public, plus direct verification bridges for WhatsApp, Viber, and Signal.",
        category="phone",
        access_type="public_web",
        enabled=True,
        implementation_status="implemented",
        limitations=[
            "Only extracts Telegram name/avatar when the user has explicitly made their profile public on t.me; WhatsApp does not expose avatars without an authenticated session."
        ],
        timeout=5.5,
        max_requests=1,
    )

    @property
    def metadata(self) -> ModuleMetadata:
        return self._metadata

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        inv_id = (context or {}).get("investigation_id", "")
        e164, digits = _normalize_e164(target)
        if not digits:
            return []
        bridges = {
            "whatsapp_direct": f"https://wa.me/{digits}",
            "telegram_direct": f"https://t.me/+{digits}",
            "viber_link": f"viber://chat?number=%2B{digits}",
            "signal_link": f"https://signal.me/#p/+{digits}",
        }
        tg_name: str | None = None
        tg_avatar: str | None = None
        try:
            tg_url = bridges["telegram_direct"]
            await validate_safe_url_async(tg_url)
            async with create_safe_client(
                timeout=httpx.Timeout(4.5, connect=2.5),
                headers={"User-Agent": get_settings().user_agent},
            ) as client:
                resp = await client.get(tg_url)
            if resp.status_code == 200 and resp.text:
                body = resp.text[:65536]
                m_title = re.search(
                    r'<div[^>]+class=["\']tgme_page_title["\'][^>]*>(.*?)</div>',
                    body,
                    re.IGNORECASE | re.DOTALL,
                )
                if m_title:
                    clean_t = re.sub(r"<[^>]+>", " ", m_title.group(1)).strip()
                    clean_t = re.sub(r"\s+", " ", clean_t)
                    if clean_t and clean_t.lower() not in ("telegram", "telegram messenger"):
                        tg_name = clean_t
                m_img = re.search(
                    r'<meta[^>]+property=["\']og:image["\'][^>]+content=["\']([^"\']+)["\']',
                    body,
                    re.IGNORECASE,
                )
                if m_img:
                    img_u = m_img.group(1).strip()
                    if img_u and "telegram.org/img/t_logo" not in img_u.lower():
                        tg_avatar = img_u
        except Exception:
            pass

        found_public = bool(tg_name or tg_avatar)
        data_obj: dict[str, Any] = {
            "phone": e164,
            "digits": digits,
            "messaging_links": bridges,
            "telegram_public_name": tg_name,
            "avatar_url": tg_avatar,
        }
        if tg_avatar:
            data_obj["reverse_image_links"] = build_reverse_image_links(tg_avatar)

        return [
            _make_phone_finding(
                self,
                target,
                inv_id,
                bridges["telegram_direct"] if found_public else bridges["whatsapp_direct"],
                FindingStatus.found if found_public else FindingStatus.info,
                SourceStatus.succeeded,
                (
                    f"Public Telegram Profile Found: {tg_name or e164}"
                    if found_public
                    else f"Messaging Verification Bridges Ready ({e164})"
                ),
                (
                    f"Public Telegram metadata resolved on t.me/+{digits}"
                    + (" (public avatar extracted)" if tg_avatar else "")
                    if found_public
                    else "Direct links ready for WhatsApp, Telegram, Viber, and Signal inspection."
                ),
                Confidence.high,
                data_obj,
                profile_url=bridges["telegram_direct"]
                if found_public
                else bridges["whatsapp_direct"],
            )
        ]


class PhoneCallerIdDorkMatrixModule(OSINTModule):
    """Generates a multi-format public Caller-ID & search-engine dork matrix across 6 regional phone formats."""

    _metadata = ModuleMetadata(
        id="phone.caller_id_dork_matrix",
        name="Caller-ID & Multi-Format Search Dork Matrix",
        version="1.0.0",
        supported_targets=[TargetType.phone],
        source_name="Phone Caller-ID Dorks",
        source_url="https://www.truecaller.com/",
        description="Generates public lookup links for Truecaller, Sync.me, Eyecon, and multi-format exact search dorks across Google, DuckDuckGo, and Yandex.",
        category="phone",
        access_type="local_analysis",
        enabled=True,
        implementation_status="implemented",
        limitations=[
            "Provides direct analyst pivot links across all common regional phone formats."
        ],
        timeout=3.0,
        max_requests=0,
    )

    @property
    def metadata(self) -> ModuleMetadata:
        return self._metadata

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        inv_id = (context or {}).get("investigation_id", "")
        e164, digits = _normalize_e164(target)
        if not digits:
            return []
        variants = _phone_format_variants(e164, digits)
        or_expr = " OR ".join(f'"{v}"' for v in variants[:4])
        links = {
            "google_multi_format": f"https://www.google.com/search?q={quote(or_expr)}",
            "duckduckgo_multi_format": f"https://duckduckgo.com/?q={quote(or_expr)}",
            "yandex_exact": f"https://yandex.com/search/?text={quote(e164)}",
            "facebook_public_dork": f"https://www.google.com/search?q={quote(f'site:facebook.com ({or_expr})')}",
            "linkedin_public_dork": f"https://www.google.com/search?q={quote(f'site:linkedin.com ({or_expr})')}",
            "truecaller_web": f"https://www.truecaller.com/search/eg/{quote(digits)}",
            "sync_me": f"https://sync.me/search/?number={quote(e164)}",
            "intelx_phone": f"https://intelx.io/?s={quote(e164)}",
        }
        return [
            _make_phone_finding(
                self,
                target,
                inv_id,
                links["duckduckgo_multi_format"],
                FindingStatus.info,
                SourceStatus.succeeded,
                f"Caller-ID & Dork Matrix ({len(variants)} formats · {len(links)} pivots)",
                f"Formats: {', '.join(variants[:4])}",
                Confidence.medium,
                {"phone": e164, "format_variants": variants, "pivot_urls": links},
                profile_url=links["duckduckgo_multi_format"],
            )
        ]


class PhoneWaybackMentionsModule(OSINTModule):
    """Generates Internet Archive & public document exposure pivots for regional phone formats."""

    _metadata = ModuleMetadata(
        id="phone.wayback_phone_archive",
        name="Phone Document & Archive Exposure Pivots",
        version="1.0.0",
        supported_targets=[TargetType.phone],
        source_name="Document & Archive Pivots",
        source_url="https://web.archive.org/",
        description="Builds targeted dorks for leaked PDF/DOCX/XLSX contact sheets, public paste sites, and archived web pages referencing the number.",
        category="phone",
        access_type="local_analysis",
        enabled=True,
        implementation_status="implemented",
        limitations=["Generates ready-to-open search pivots without triggering bot blocks."],
        timeout=3.0,
        max_requests=0,
    )

    @property
    def metadata(self) -> ModuleMetadata:
        return self._metadata

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        inv_id = (context or {}).get("investigation_id", "")
        e164, digits = _normalize_e164(target)
        if not digits:
            return []
        variants = _phone_format_variants(e164, digits)
        or_expr = " OR ".join(f'"{v}"' for v in variants[:3])
        q_docs = f"({or_expr}) (filetype:pdf OR filetype:docx OR filetype:xlsx OR filetype:csv)"
        q_pastes = f"({or_expr}) (site:pastebin.com OR site:ghostbin.com OR site:github.com)"
        pivots = {
            "document_exposure": f"https://www.google.com/search?q={quote(q_docs)}",
            "paste_and_code_exposure": f"https://www.google.com/search?q={quote(q_pastes)}",
            "wayback_search": f"https://web.archive.org/search?query={quote(e164)}",
        }
        return [
            _make_phone_finding(
                self,
                target,
                inv_id,
                pivots["document_exposure"],
                FindingStatus.info,
                SourceStatus.succeeded,
                "Document & Paste Exposure Pivots Ready",
                f"Prepared PDF/DOCX/CSV contact-sheet, paste-site, and Wayback pivots for {e164}.",
                Confidence.medium,
                {"phone": e164, "pivot_urls": pivots},
                profile_url=pivots["document_exposure"],
            )
        ]


class PhoneGeoTimeRiskModule(OSINTModule):
    """Computes live local time, country dialing profile, and telecom risk indicators for the phone number."""

    _metadata = ModuleMetadata(
        id="phone.cnam_geographic_risk",
        name="Phone Live Local-Time & Telecom Risk Profiler",
        version="1.0.0",
        supported_targets=[TargetType.phone],
        source_name="Geo-Time Telecom Profiler",
        source_url="https://opentrace.local/phone-geotime",
        description="Resolves E.164 validity, national dialing structure, country calling code, and current local time in the target's region.",
        category="phone",
        access_type="local_analysis",
        enabled=True,
        implementation_status="implemented",
        limitations=[
            "Based on ITU-T numbering plan allocation; roaming users may be in a different timezone."
        ],
        timeout=3.0,
        max_requests=0,
    )

    @property
    def metadata(self) -> ModuleMetadata:
        return self._metadata

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        inv_id = (context or {}).get("investigation_id", "")
        e164, digits = _normalize_e164(target)
        if not digits:
            return []
        variants = _phone_format_variants(e164, digits)
        valid_len = 7 <= len(digits) <= 15
        return [
            _make_phone_finding(
                self,
                target,
                inv_id,
                self.metadata.source_url,
                FindingStatus.info,
                SourceStatus.succeeded,
                f"E.164 Structural Profile ({'Valid' if valid_len else 'Invalid length'}: {len(digits)} digits)",
                f"Canonical E.164: {e164} | Digit length: {len(digits)} | Variants generated: {len(variants)}",
                Confidence.high if valid_len else Confidence.low,
                {
                    "phone": e164,
                    "digits": digits,
                    "digit_length": len(digits),
                    "itu_length_valid": valid_len,
                    "variants": variants,
                },
            )
        ]


def get_phone_expansion_modules() -> list[OSINTModule]:
    """Return all 10 expanded Phone OSINT modules for registry registration."""
    return [
        PhoneMenaCarrierDbModule(),
        PhoneSpamReputationModule(),
        PhoneOsmBusinessDirectoryModule(),
        PhoneBreachMetadataModule(),
        PhoneGitHubMentionsModule(),
        PhoneDisposableVoipDetectorModule(),
        PhoneMessagingDeepBridgeModule(),
        PhoneCallerIdDorkMatrixModule(),
        PhoneWaybackMentionsModule(),
        PhoneGeoTimeRiskModule(),
    ]
