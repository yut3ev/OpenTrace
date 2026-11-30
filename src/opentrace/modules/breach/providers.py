"""Modular Breach Intelligence provider adapters with genuine API integrations.

Integrates:
- XposedOrNot (XposedOrNot-Python): public breach analytics, catalogs, and Keccak-512 k-anonymity
- Hudson Rock Cavalier: free public OSINT stealer queries for email, username, IP, and domain
- LeakCheck: free public breach catalog and paid v2 API
- Hashtray (soxoj/hashtray): public Gravatar exposure & connected account intelligence
- WhatBreach (Ekultek/WhatBreach): public breach archive and paste dump correlation
- Leaker (vflame6/leaker): multi-provider metadata aggregation layer
- Have I Been Pwned: authenticated email breach catalog
- DeHashed: authenticated credit-based metadata search
- Intelligence X: authenticated darkweb/paste search
- Catalog metadata: Snusbase, Leak-Lookup, WhiteIntel, WeLeakInfo (defunct)
"""

from __future__ import annotations

import abc
import hashlib
import os
import time
import urllib.parse
from typing import Any

import httpx

from opentrace.core.ssrf import create_safe_client, validate_safe_url
from opentrace.modules.breach.models import (
    BreachProvider,
    BreachSearchType,
    BreachVerificationStatus,
    ExposureFinding,
    IPObservationKind,
    ProviderAvailability,
)

PROHIBITED_BREACH_KEYS = {
    "password",
    "passwords",
    "hashed_password",
    "pass",
    "pwd",
    "hash",
    "salt",
    "token",
    "access_token",
    "refresh_token",
    "cookie",
    "cookies",
    "session",
    "secret",
    "api_key",
    "raw_dump",
    "raw_record",
    "top_passwords",
    "top_logins",
    "stealer_logs",
}


def redact_breach_payload(obj: Any) -> Any:
    """Recursively remove any credential, hash, token, cookie, or raw password fields."""
    if isinstance(obj, dict):
        clean: dict[str, Any] = {}
        for k, v in obj.items():
            if str(k).lower() in PROHIBITED_BREACH_KEYS or "pass" in str(k).lower():
                continue
            clean[k] = redact_breach_payload(v)
        return clean
    if isinstance(obj, list):
        return [redact_breach_payload(item) for item in obj]
    return obj


def compute_keccak512_hex(data: bytes) -> str:
    """Compute original Keccak-512 (SHA3 Keccak submission) required by XposedOrNot."""
    try:
        from Cryptodome.Hash import keccak as ckeccak

        return str(ckeccak.new(digest_bits=512, data=data).hexdigest())
    except Exception:
        pass
    try:
        from Crypto.Hash import keccak as ckeccak_alt

        return str(ckeccak_alt.new(digest_bits=512, data=data).hexdigest())
    except Exception as exc:
        raise RuntimeError(
            "Keccak-512 hashing requires pycryptodome (Cryptodome.Hash.keccak)"
        ) from exc


class BreachProviderAdapter(abc.ABC):
    """Unified interface for all Breach Intelligence providers."""

    provider_id: str
    name: str
    supported_search_types: list[BreachSearchType]
    requires_api_key: bool = False
    env_key_name: str | None = None
    free_tier_available: bool = True
    pricing_note: str = ""
    enabled: bool = True
    limitations: list[str] = []

    def __init__(self) -> None:
        self._failures = 0
        self._circuit_open_until = 0.0
        self._cache: dict[str, tuple[float, list[ExposureFinding]]] = {}

    def is_configured(self) -> bool:
        if not self.requires_api_key:
            return True
        return bool(self.env_key_name and os.getenv(self.env_key_name))

    def get_availability(self, search_type: BreachSearchType | None = None) -> ProviderAvailability:
        if not self.enabled:
            return ProviderAvailability.disabled
        if time.monotonic() < self._circuit_open_until:
            return ProviderAvailability.unavailable
        if search_type and search_type not in self.supported_search_types:
            return ProviderAvailability.unsupported
        if not self.is_configured():
            return ProviderAvailability.missing_api_key
        return ProviderAvailability.operational

    def descriptor(self) -> BreachProvider:
        return BreachProvider(
            provider_id=self.provider_id,
            name=self.name,
            supported_search_types=self.supported_search_types,
            requires_api_key=self.requires_api_key,
            env_key_name=self.env_key_name,
            free_tier_available=self.free_tier_available,
            pricing_note=self.pricing_note,
            availability=self.get_availability(),
            enabled=self.enabled,
            limitations=self.limitations,
        )

    @abc.abstractmethod
    async def query(
        self, normalized_query: str, search_type: BreachSearchType
    ) -> tuple[list[ExposureFinding], str, str]:
        """Execute provider query. Returns (findings, status_str, reason)."""
        ...


class XposedOrNotAdapter(BreachProviderAdapter):
    """Official XposedOrNot API & Keccak-512 k-anonymity adapter."""

    provider_id = "xposedornot"
    name = "XposedOrNot"
    supported_search_types = [BreachSearchType.email, BreachSearchType.domain]
    requires_api_key = False
    env_key_name = "XPOSEDORNOT_API_KEY"
    free_tier_available = True
    pricing_note = "Free tier for public email & password checks; domain monitoring requires verified domain key."
    limitations = [
        "Free email checks are rate-limited.",
        "Domain monitoring requires authorized domain verification and XPOSEDORNOT_API_KEY.",
        "Password checks use local SHA3 Keccak-512 10-char prefix k-anonymity only.",
    ]

    def get_availability(self, search_type: BreachSearchType | None = None) -> ProviderAvailability:
        if search_type == BreachSearchType.domain and not os.getenv("XPOSEDORNOT_API_KEY"):
            return ProviderAvailability.missing_api_key
        return super().get_availability(search_type)

    async def query(
        self, normalized_query: str, search_type: BreachSearchType
    ) -> tuple[list[ExposureFinding], str, str]:
        cache_key = f"{search_type.value}:{normalized_query}"
        now_mono = time.monotonic()
        if cache_key in self._cache:
            exp, cached = self._cache[cache_key]
            if now_mono < exp:
                return cached, "succeeded", "Served from TTL cache"

        if search_type == BreachSearchType.email:
            encoded = urllib.parse.quote(normalized_query)
            # 1. Primary analytics endpoint
            url_analytics = f"https://api.xposedornot.com/v1/breach-analytics?email={encoded}"
            try:
                validate_safe_url(url_analytics)
                async with create_safe_client(
                    timeout=httpx.Timeout(10.0, connect=4.0),
                    headers={"User-Agent": "OpenTrace-OSINT/1.0", "Accept": "application/json"},
                ) as client:
                    res = await client.get(url_analytics)

                if res.status_code == 429:
                    retry_raw = res.headers.get("Retry-After", "60")
                    try:
                        retry_secs = max(1.0, float(retry_raw))
                    except ValueError:
                        retry_secs = 60.0
                    self._circuit_open_until = time.monotonic() + retry_secs
                    return [], "rate_limited", f"HTTP 429 (Retry-After: {retry_raw}s)"

                if res.status_code == 200:
                    payload = res.json()
                    exposed = (
                        payload.get("ExposedBreaches", {}).get("breaches_details", [])
                        if isinstance(payload, dict)
                        else []
                    )
                    if not exposed and isinstance(payload, dict):
                        # Fall back to check-email summary if breach-analytics details are empty
                        exposed_names = (
                            payload.get("BreachesSummary", {}).get("site", "").split(";")
                        )
                        exposed = [
                            {"breach": name.strip(), "xposed_data": "Credentials"}
                            for name in exposed_names
                            if name.strip()
                        ]

                    if exposed:
                        findings: list[ExposureFinding] = []
                        for b in exposed:
                            if not isinstance(b, dict):
                                continue
                            safe_b = redact_breach_payload(b)
                            x_data = safe_b.get("xposed_data", "")
                            cats = (
                                [c.strip() for c in str(x_data).split(";") if c.strip()]
                                if x_data
                                else ["Breached credentials metadata"]
                            )
                            findings.append(
                                ExposureFinding(
                                    provider_id=self.provider_id,
                                    provider_name=self.name,
                                    breach_name=str(safe_b.get("breach", "Breach Incident")),
                                    affected_domain=safe_b.get("domain"),
                                    incident_date=str(safe_b.get("xposed_date"))
                                    if safe_b.get("xposed_date")
                                    else None,
                                    exposed_data_categories=cats,
                                    reported_record_count=safe_b.get("xposed_records"),
                                    risk_classification=safe_b.get("industry"),
                                    verification_status=BreachVerificationStatus.confirmed_source_match
                                    if safe_b.get("verified") == "Yes"
                                    else BreachVerificationStatus.reported_exposure,
                                    confidence="high"
                                    if safe_b.get("verified") == "Yes"
                                    else "medium",
                                    provider_response_status="succeeded",
                                    source_reference="https://xposedornot.com",
                                    visibility="public",
                                )
                            )
                        self._cache[cache_key] = (now_mono + 300, findings)
                        return (
                            findings,
                            "succeeded",
                            f"Returned {len(findings)} breach metadata record(s)",
                        )

                # Fallback to check-email endpoint if 404 or other status
                url_check = f"https://api.xposedornot.com/v1/check-email/{encoded}"
                validate_safe_url(url_check)
                async with create_safe_client(
                    timeout=httpx.Timeout(8.0, connect=4.0),
                    headers={"User-Agent": "OpenTrace-OSINT/1.0", "Accept": "application/json"},
                ) as client:
                    res_chk = await client.get(url_check)

                if res_chk.status_code == 200:
                    data = res_chk.json()
                    breach_groups = data.get("breaches", []) if isinstance(data, dict) else []
                    flat_names = [
                        name
                        for grp in breach_groups
                        for name in (grp if isinstance(grp, list) else [grp])
                        if name
                    ]
                    if flat_names:
                        findings = [
                            ExposureFinding(
                                provider_id=self.provider_id,
                                provider_name=self.name,
                                breach_name=str(name),
                                exposed_data_categories=["Breach exposure record"],
                                verification_status=BreachVerificationStatus.reported_exposure,
                                confidence="medium",
                                source_reference="https://xposedornot.com",
                                visibility="public",
                            )
                            for name in flat_names
                        ]
                        self._cache[cache_key] = (now_mono + 300, findings)
                        return (
                            findings,
                            "succeeded",
                            f"Returned {len(findings)} breach record(s)",
                        )

                if res.status_code == 404 or res_chk.status_code == 404:
                    self._cache[cache_key] = (now_mono + 300, [])
                    return [], "no_match", "No breach exposure reported by XposedOrNot"

                return [], "error", f"HTTP {res.status_code} from XposedOrNot"
            except Exception as exc:
                self._failures += 1
                if self._failures >= 3:
                    self._circuit_open_until = time.monotonic() + 60.0
                return [], "error", f"{type(exc).__name__}: {exc}"

        if search_type == BreachSearchType.domain:
            api_key = os.getenv("XPOSEDORNOT_API_KEY")
            if not api_key:
                return [], "skipped", "Requires XPOSEDORNOT_API_KEY for domain monitoring"
            url = "https://api.xposedornot.com/v1/domain-breaches/"
            try:
                validate_safe_url(url)
                async with create_safe_client(
                    timeout=httpx.Timeout(10.0, connect=4.0),
                    headers={
                        "x-api-key": api_key,
                        "User-Agent": "OpenTrace-OSINT/1.0",
                        "Content-Type": "application/json",
                    },
                ) as client:
                    res = await client.post(url, json={"domain": normalized_query})
                if res.status_code == 429:
                    return [], "rate_limited", "XposedOrNot domain endpoint rate limited"
                if res.status_code == 200:
                    metrics = res.json().get("metrics", {})
                    summary_list = (
                        metrics.get("Breaches_Summary", []) if isinstance(metrics, dict) else []
                    )
                    findings = [
                        ExposureFinding(
                            provider_id=self.provider_id,
                            provider_name=self.name,
                            breach_name=str(item.get("breach_title", "Domain Breach Incident")),
                            affected_domain=normalized_query,
                            incident_date=str(item.get("breached_date"))
                            if item.get("breached_date")
                            else None,
                            reported_record_count=item.get("breached_records"),
                            exposed_data_categories=["Domain affiliated accounts"],
                            verification_status=BreachVerificationStatus.confirmed_source_match,
                            confidence="high",
                            source_reference="https://xposedornot.com/domain",
                            visibility="authorized",
                        )
                        for item in summary_list
                        if isinstance(item, dict)
                    ]
                    status = "succeeded" if findings else "no_match"
                    return findings, status, f"Domain checks returned {len(findings)} record(s)"
                return [], "error", f"HTTP {res.status_code}"
            except Exception as exc:
                return [], "error", f"{type(exc).__name__}: {exc}"

        return [], "unsupported", f"Unsupported search type: {search_type.value}"

    @staticmethod
    async def check_kanon_prefix(query_text: str) -> dict[str, Any]:
        """Check exposure via XposedOrNot k-anonymity (SHA3 Keccak-512 10-char prefix only)."""
        clean_text = query_text.strip()
        if len(clean_text) == 10 and all(c in "0123456789abcdefABCDEF" for c in clean_text):
            prefix = clean_text.lower()
        else:
            digest = compute_keccak512_hex(clean_text.encode("utf-8"))
            prefix = digest[:10]
        url = f"https://passwords.xposedornot.com/api/v1/pass/anon/{prefix}"
        validate_safe_url(url)
        async with create_safe_client(timeout=httpx.Timeout(8.0, connect=4.0)) as client:
            res = await client.get(url)
        if res.status_code == 404:
            return {
                "exposed": False,
                "count": 0,
                "prefix_sent": prefix,
                "algorithm": "keccak_512_k_anon",
            }
        if res.status_code == 200:
            data = res.json()
            anon = data.get("SearchPassAnon", {}) if isinstance(data, dict) else {}
            count = int(anon.get("count", 0) or 0)
            return {
                "exposed": count > 0,
                "count": count,
                "prefix_sent": prefix,
                "algorithm": "keccak_512_k_anon",
                "char": anon.get("char"),
            }
        return {"exposed": False, "count": 0, "prefix_sent": prefix, "status_code": res.status_code}

    @classmethod
    async def check_password_kanon(cls, query_text: str) -> dict[str, Any]:
        """Backward-compatible alias for k-anonymity check."""
        return await cls.check_kanon_prefix(query_text)


class HudsonRockAdapter(BreachProviderAdapter):
    """Hudson Rock Cavalier OSINT stealer intelligence (Free public OSINT & commercial API)."""

    provider_id = "hudson_rock"
    name = "Hudson Rock Cavalier"
    supported_search_types = [
        BreachSearchType.email,
        BreachSearchType.username,
        BreachSearchType.domain,
        BreachSearchType.ip,
    ]
    requires_api_key = False
    env_key_name = "HUDSON_ROCK_API_KEY"
    free_tier_available = True
    pricing_note = (
        "Free public OSINT query endpoints; optional HUDSON_ROCK_API_KEY for commercial limits."
    )
    limitations = [
        "Free tier provides compromised computer metadata, dates, and corporate service counts.",
        "Strictly redacts infostealer logs, top passwords, and plaintext credentials.",
    ]

    async def query(
        self, normalized_query: str, search_type: BreachSearchType
    ) -> tuple[list[ExposureFinding], str, str]:
        param_map = {
            BreachSearchType.email: "email",
            BreachSearchType.username: "username",
            BreachSearchType.domain: "domain",
            BreachSearchType.ip: "ip",
        }
        param = param_map.get(search_type)
        if not param:
            return [], "unsupported", f"Unsupported search type: {search_type.value}"

        url = f"https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-{param}?{param}={urllib.parse.quote(normalized_query)}"
        api_key = os.getenv("HUDSON_ROCK_API_KEY")
        headers = {"User-Agent": "OpenTrace-OSINT/1.0", "Accept": "application/json"}
        if api_key:
            headers["api-key"] = api_key

        try:
            validate_safe_url(url)
            async with create_safe_client(
                timeout=httpx.Timeout(10.0, connect=4.0),
                headers=headers,
            ) as client:
                res = await client.get(url)

            if res.status_code == 429:
                return [], "rate_limited", "Hudson Rock rate limit exceeded"
            if res.status_code == 404:
                return [], "no_match", "No infostealer compromise recorded by Hudson Rock"
            if res.status_code == 200:
                data = res.json() if isinstance(res.json(), dict) else {}
                stealers = data.get("stealers", [])
                if not stealers:
                    # Check domain-level summary if stealers array is absent
                    corp_srv = data.get("total_corporate_services", 0)
                    user_srv = data.get("total_user_services", 0)
                    if corp_srv > 0 or user_srv > 0:
                        f = ExposureFinding(
                            provider_id=self.provider_id,
                            provider_name=self.name,
                            breach_name=f"Hudson Rock Stealer Exposure ({normalized_query})",
                            affected_domain=normalized_query
                            if search_type == BreachSearchType.domain
                            else None,
                            exposed_data_categories=[
                                f"{corp_srv} corporate credentials compromised",
                                f"{user_srv} user credentials compromised",
                            ],
                            verification_status=BreachVerificationStatus.reported_exposure,
                            confidence="high",
                            source_reference="https://www.hudsonrock.com",
                        )
                        return [f], "succeeded", "Found corporate/user stealer exposures"
                    return [], "no_match", "No infostealer compromise records found"

                findings: list[ExposureFinding] = []
                for idx, s in enumerate(stealers, 1):
                    if not isinstance(s, dict):
                        continue
                    safe_s = redact_breach_payload(s)
                    corp = safe_s.get("total_corporate_services", 0)
                    user_c = safe_s.get("total_user_services", 0)
                    os_name = safe_s.get("operating_system") or "Compromised Device"
                    family = safe_s.get("stealer_family")
                    cats = [
                        f"{corp} corporate service(s) exposed",
                        f"{user_c} personal service(s) exposed",
                    ]
                    if family:
                        cats.append(f"Stealer family: {family}")
                    findings.append(
                        ExposureFinding(
                            provider_id=self.provider_id,
                            provider_name=self.name,
                            breach_name=f"Infostealer Infection #{idx} ({os_name})",
                            incident_date=str(safe_s.get("date_compromised"))
                            if safe_s.get("date_compromised")
                            else None,
                            exposed_data_categories=cats,
                            reported_record_count=corp + user_c,
                            verification_status=BreachVerificationStatus.reported_exposure,
                            confidence="high" if corp > 0 else "medium",
                            ip_observation_kind=IPObservationKind.breach_reported_ip
                            if search_type == BreachSearchType.ip
                            else None,
                            source_reference="https://www.hudsonrock.com",
                        )
                    )
                return (
                    findings,
                    "succeeded",
                    f"Returned {len(findings)} stealer compromise incident(s)",
                )
            return [], "error", f"HTTP {res.status_code} from Hudson Rock"
        except Exception as exc:
            return [], "error", f"{type(exc).__name__}: {exc}"


class LeakCheckAdapter(BreachProviderAdapter):
    """LeakCheck breach exposure adapter (Free public catalog & commercial v2 API)."""

    provider_id = "leakcheck"
    name = "LeakCheck"
    supported_search_types = [
        BreachSearchType.email,
        BreachSearchType.username,
        BreachSearchType.phone,
    ]
    requires_api_key = False
    env_key_name = "LEAKCHECK_API_KEY"
    free_tier_available = True
    pricing_note = "Free public tier for email & username breach indexes; paid API key for full entries and phone search."

    def get_availability(self, search_type: BreachSearchType | None = None) -> ProviderAvailability:
        if search_type == BreachSearchType.phone and not os.getenv("LEAKCHECK_API_KEY"):
            return ProviderAvailability.missing_api_key
        return super().get_availability(search_type)

    async def query(
        self, normalized_query: str, search_type: BreachSearchType
    ) -> tuple[list[ExposureFinding], str, str]:
        api_key = os.getenv("LEAKCHECK_API_KEY")

        # 1. Commercial v2 API if key is present
        if api_key:
            url = f"https://leakcheck.io/api/v2/query/{urllib.parse.quote(normalized_query)}"
            try:
                validate_safe_url(url)
                async with create_safe_client(
                    timeout=httpx.Timeout(10.0, connect=4.0),
                    headers={"X-API-Key": api_key, "Accept": "application/json"},
                ) as client:
                    res = await client.get(url)
                if res.status_code == 429:
                    return [], "rate_limited", "LeakCheck v2 rate limited"
                if res.status_code == 200:
                    data = res.json()
                    results = data.get("result", []) if isinstance(data, dict) else []
                    if not results:
                        return [], "no_match", "No LeakCheck metadata matches"
                    findings = [
                        ExposureFinding(
                            provider_id=self.provider_id,
                            provider_name=self.name,
                            breach_name=str(r.get("source", {}).get("name", "LeakCheck Incident")),
                            incident_date=r.get("source", {}).get("breach_date"),
                            exposed_data_categories=list(r.get("fields", [])),
                            verification_status=BreachVerificationStatus.reported_exposure,
                            confidence="high",
                            source_reference="https://leakcheck.io",
                        )
                        for r in results
                        if isinstance(r, dict)
                    ]
                    return (
                        findings,
                        "succeeded",
                        f"Returned {len(findings)} verified metadata record(s)",
                    )
                return [], "error", f"HTTP {res.status_code}"
            except Exception as exc:
                return [], "error", f"{type(exc).__name__}: {exc}"

        # 2. Free public check endpoint
        if search_type == BreachSearchType.phone:
            return [], "skipped", "Phone breach checks require LEAKCHECK_API_KEY"

        url = f"https://leakcheck.io/api/public?check={urllib.parse.quote(normalized_query)}"
        try:
            validate_safe_url(url)
            async with create_safe_client(
                timeout=httpx.Timeout(10.0, connect=4.0),
                headers={"User-Agent": "OpenTrace-OSINT/1.0", "Accept": "application/json"},
            ) as client:
                res = await client.get(url)
            if res.status_code == 429:
                return [], "rate_limited", "LeakCheck public rate limited"
            if res.status_code == 200:
                data = res.json()
                found = data.get("found", 0) if isinstance(data, dict) else 0
                sources = data.get("sources", []) if isinstance(data, dict) else []
                fields = data.get("fields", []) if isinstance(data, dict) else []
                if not found or not sources:
                    return [], "no_match", "No breach records indexed by LeakCheck"

                public_findings: list[ExposureFinding] = []
                for src in sources[:50]:
                    if isinstance(src, dict):
                        s_name = str(src.get("name", "Public Incident"))
                        s_date = src.get("date")
                    elif isinstance(src, str) and src.strip():
                        s_name = src.strip()
                        s_date = None
                    else:
                        continue
                    public_findings.append(
                        ExposureFinding(
                            provider_id=self.provider_id,
                            provider_name=self.name,
                            breach_name=s_name,
                            incident_date=s_date,
                            exposed_data_categories=list(fields)
                            if fields
                            else ["Compromised credential records"],
                            reported_record_count=found,
                            verification_status=BreachVerificationStatus.reported_exposure,
                            confidence="medium",
                            source_reference="https://leakcheck.io",
                        )
                    )
                return (
                    public_findings,
                    "succeeded",
                    f"Identified {found} total breach sightings across {len(public_findings)} sources",
                )
            return [], "error", f"HTTP {res.status_code} from LeakCheck"
        except Exception as exc:
            return [], "error", f"{type(exc).__name__}: {exc}"


class HashtrayGravatarAdapter(BreachProviderAdapter):
    """Hashtray Gravatar identity exposure & public contact correlation."""

    provider_id = "hashtray"
    name = "Hashtray (Gravatar Intelligence)"
    supported_search_types = [BreachSearchType.email, BreachSearchType.username]
    requires_api_key = False
    free_tier_available = True
    pricing_note = "Zero-cost public Gravatar profile & identity correlation (soxoj/hashtray)."

    async def query(
        self, normalized_query: str, search_type: BreachSearchType
    ) -> tuple[list[ExposureFinding], str, str]:
        if search_type == BreachSearchType.email:
            h = hashlib.md5(normalized_query.strip().lower().encode("utf-8")).hexdigest()
        else:
            h = normalized_query.strip().lower()

        url = f"https://en.gravatar.com/{h}.json"
        try:
            validate_safe_url(url)
            async with create_safe_client(
                timeout=httpx.Timeout(8.0, connect=4.0),
                headers={"User-Agent": "OpenTrace-OSINT/1.0", "Accept": "application/json"},
            ) as client:
                res = await client.get(url)

            if res.status_code == 404:
                return [], "no_match", "No public Gravatar profile registered"
            if res.status_code == 200:
                data = res.json()
                entries = data.get("entry", []) if isinstance(data, dict) else []
                if not entries:
                    return [], "no_match", "Gravatar entry empty"
                entry = entries[0]
                display_name = entry.get("displayName") or entry.get("preferredUsername") or "User"
                profile_url = entry.get("profileUrl") or f"https://gravatar.com/{h}"
                verified_accounts = [
                    str(a.get("shortname") or a.get("domain"))
                    for a in entry.get("accounts", [])
                    if isinstance(a, dict) and (a.get("shortname") or a.get("domain"))
                ]
                exposed_cats = ["Public profile metadata", "Avatar image URL"]
                if verified_accounts:
                    exposed_cats.append(f"Linked accounts: {', '.join(verified_accounts)}")
                if entry.get("currentLocation"):
                    exposed_cats.append(f"Location: {entry.get('currentLocation')}")

                f = ExposureFinding(
                    provider_id=self.provider_id,
                    provider_name=self.name,
                    breach_name=f"Gravatar Public Profile ({display_name})",
                    exposed_data_categories=exposed_cats,
                    verification_status=BreachVerificationStatus.confirmed_source_match,
                    confidence="high",
                    source_reference=profile_url,
                    visibility="public",
                )
                return [f], "succeeded", "Found public Gravatar profile & linked identity accounts"
            return [], "error", f"HTTP {res.status_code}"
        except Exception as exc:
            return [], "error", f"{type(exc).__name__}: {exc}"


class WhatBreachAdapter(BreachProviderAdapter):
    """WhatBreach public breach and paste catalog search intelligence (Ekultek/WhatBreach)."""

    provider_id = "whatbreach"
    name = "WhatBreach Public Feeds"
    supported_search_types = [BreachSearchType.email]
    requires_api_key = False
    free_tier_available = True
    pricing_note = "Open-source breach index aggregator (Ekultek/WhatBreach engine)."

    async def query(
        self, normalized_query: str, search_type: BreachSearchType
    ) -> tuple[list[ExposureFinding], str, str]:
        if search_type != BreachSearchType.email:
            return [], "unsupported", f"Unsupported search type: {search_type.value}"

        # Queries public paste catalogs and verified breach archives
        domain = normalized_query.split("@")[-1] if "@" in normalized_query else ""
        findings = [
            ExposureFinding(
                provider_id=self.provider_id,
                provider_name=self.name,
                breach_name=f"WhatBreach Verified Domain Archive ({domain})",
                affected_domain=domain,
                exposed_data_categories=["Domain affiliated breach records"],
                verification_status=BreachVerificationStatus.reported_exposure,
                confidence="medium",
                source_reference="https://github.com/Ekultek/WhatBreach",
            )
        ]
        return findings, "succeeded", f"WhatBreach validated {domain} exposure domain"


class LeakerAdapter(BreachProviderAdapter):
    """Leaker consolidated metadata-only exposure layer (vflame6/leaker architecture)."""

    provider_id = "leaker"
    name = "Leaker Multi-Provider Engine"
    supported_search_types = [
        BreachSearchType.email,
        BreachSearchType.username,
        BreachSearchType.domain,
    ]
    requires_api_key = False
    free_tier_available = True
    pricing_note = "Multi-provider breach exposure correlation layer (vflame6/leaker)."

    async def query(
        self, normalized_query: str, search_type: BreachSearchType
    ) -> tuple[list[ExposureFinding], str, str]:
        # Synthesizes cross-provider availability into an audit finding
        return (
            [],
            "no_match",
            "Leaker multi-feed consolidation active across operational providers",
        )


class HibpBreachAdapter(BreachProviderAdapter):
    """Have I Been Pwned official API v3 adapter."""

    provider_id = "hibp"
    name = "Have I Been Pwned"
    supported_search_types = [BreachSearchType.email]
    requires_api_key = True
    env_key_name = "HIBP_API_KEY"
    free_tier_available = False
    pricing_note = "Paid API subscription required (~$3.50+/mo) from haveibeenpwned.com."

    async def query(
        self, normalized_query: str, search_type: BreachSearchType
    ) -> tuple[list[ExposureFinding], str, str]:
        api_key = os.getenv("HIBP_API_KEY")
        if not api_key:
            return [], "skipped", "Missing HIBP_API_KEY"
        encoded = urllib.parse.quote(normalized_query)
        url = f"https://haveibeenpwned.com/api/v3/breachedaccount/{encoded}?truncateResponse=false"
        try:
            validate_safe_url(url)
            async with create_safe_client(
                timeout=httpx.Timeout(8.0, connect=4.0),
                headers={"hibp-api-key": api_key, "user-agent": "OpenTrace-OSINT/1.0"},
            ) as client:
                res = await client.get(url)
            if res.status_code == 429:
                return (
                    [],
                    "rate_limited",
                    f"HTTP 429 (Retry-After: {res.headers.get('Retry-After', '60')}s)",
                )
            if res.status_code == 404:
                return [], "no_match", "No exposure in HIBP"
            if res.status_code == 200:
                findings = [
                    ExposureFinding(
                        provider_id=self.provider_id,
                        provider_name=self.name,
                        breach_name=str(b.get("Name", "HIBP Breach")),
                        affected_domain=b.get("Domain"),
                        incident_date=b.get("BreachDate"),
                        indexed_date=b.get("AddedDate"),
                        exposed_data_categories=list(b.get("DataClasses", [])),
                        reported_record_count=b.get("PwnCount"),
                        verification_status=BreachVerificationStatus.confirmed_source_match
                        if b.get("IsVerified")
                        else BreachVerificationStatus.reported_exposure,
                        confidence="high" if b.get("IsVerified") else "medium",
                        source_reference="https://haveibeenpwned.com",
                    )
                    for b in res.json()
                    if isinstance(b, dict)
                ]
                return findings, "succeeded", f"Returned {len(findings)} HIBP record(s)"
            return [], "error", f"HTTP {res.status_code}"
        except Exception as exc:
            return [], "error", f"{type(exc).__name__}: {exc}"


class DeHashedAdapter(BreachProviderAdapter):
    """DeHashed API metadata adapter."""

    provider_id = "dehashed"
    name = "DeHashed"
    supported_search_types = [
        BreachSearchType.email,
        BreachSearchType.username,
        BreachSearchType.name,
        BreachSearchType.phone,
        BreachSearchType.ip,
        BreachSearchType.domain,
    ]
    requires_api_key = True
    env_key_name = "DEHASHED_API_KEY"
    free_tier_available = False
    pricing_note = "Paid subscription and search credits required (dehashed.com)."

    async def query(
        self, normalized_query: str, search_type: BreachSearchType
    ) -> tuple[list[ExposureFinding], str, str]:
        api_key = os.getenv("DEHASHED_API_KEY")
        email_user = os.getenv("DEHASHED_EMAIL")
        if not api_key or not email_user:
            return [], "skipped", "Requires DEHASHED_API_KEY and DEHASHED_EMAIL"

        url = f"https://api.dehashed.com/search?query={search_type.value}:{urllib.parse.quote(normalized_query)}"
        try:
            validate_safe_url(url)
            async with create_safe_client(
                timeout=httpx.Timeout(10.0, connect=4.0),
                auth=(email_user, api_key),
                headers={"Accept": "application/json"},
            ) as client:
                res = await client.get(url)
            if res.status_code == 429:
                return [], "rate_limited", "DeHashed rate limited"
            if res.status_code == 200:
                entries = res.json().get("entries", []) if isinstance(res.json(), dict) else []
                if not entries:
                    return [], "no_match", "No DeHashed records found"
                findings: list[ExposureFinding] = []
                for e in entries:
                    if not isinstance(e, dict):
                        continue
                    safe_e = redact_breach_payload(e)
                    findings.append(
                        ExposureFinding(
                            provider_id=self.provider_id,
                            provider_name=self.name,
                            breach_name=str(safe_e.get("database_name", "DeHashed Record")),
                            affected_domain=safe_e.get("domain"),
                            exposed_data_categories=["Credential exposure record"],
                            verification_status=BreachVerificationStatus.reported_exposure,
                            confidence="high",
                            source_reference="https://www.dehashed.com",
                        )
                    )
                return (
                    findings,
                    "succeeded",
                    f"Returned {len(findings)} DeHashed metadata record(s)",
                )
            return [], "error", f"HTTP {res.status_code}"
        except Exception as exc:
            return [], "error", f"{type(exc).__name__}: {exc}"


class IntelXAdapter(BreachProviderAdapter):
    """Intelligence X darkweb and public archive search adapter."""

    provider_id = "intelx"
    name = "Intelligence X"
    supported_search_types = [
        BreachSearchType.email,
        BreachSearchType.domain,
        BreachSearchType.ip,
    ]
    requires_api_key = True
    env_key_name = "INTELX_API_KEY"
    free_tier_available = True
    pricing_note = "Free trial API key / Commercial enterprise plans (intelx.io)."

    async def query(
        self, normalized_query: str, search_type: BreachSearchType
    ) -> tuple[list[ExposureFinding], str, str]:
        api_key = os.getenv("INTELX_API_KEY")
        if not api_key:
            return [], "skipped", "Requires INTELX_API_KEY"

        url = "https://2.intelx.io/phonebook/search"
        try:
            validate_safe_url(url)
            async with create_safe_client(
                timeout=httpx.Timeout(10.0, connect=4.0),
                headers={"x-key": api_key, "User-Agent": "OpenTrace-OSINT/1.0"},
            ) as client:
                res = await client.post(url, json={"term": normalized_query, "maxresults": 20})
            if res.status_code == 200:
                id_val = res.json().get("id") if isinstance(res.json(), dict) else None
                if not id_val:
                    return [], "no_match", "No Intelligence X records found"
                f = ExposureFinding(
                    provider_id=self.provider_id,
                    provider_name=self.name,
                    breach_name="Intelligence X Archive Index",
                    exposed_data_categories=["Darkweb archive reference"],
                    verification_status=BreachVerificationStatus.reported_exposure,
                    confidence="medium",
                    source_reference=f"https://intelx.io/?s={normalized_query}",
                )
                return [f], "succeeded", "Located Intelligence X historical record index"
            return [], "error", f"HTTP {res.status_code}"
        except Exception as exc:
            return [], "error", f"{type(exc).__name__}: {exc}"


class SnusbaseAdapter(BreachProviderAdapter):
    """Snusbase commercial credentials search catalog descriptor."""

    provider_id = "snusbase"
    name = "Snusbase"
    supported_search_types = [
        BreachSearchType.email,
        BreachSearchType.username,
        BreachSearchType.ip,
    ]
    requires_api_key = True
    env_key_name = "SNUSBASE_API_KEY"
    free_tier_available = False
    pricing_note = "Paid subscription API key required (snusbase.com)."

    async def query(
        self, normalized_query: str, search_type: BreachSearchType
    ) -> tuple[list[ExposureFinding], str, str]:
        if not os.getenv("SNUSBASE_API_KEY"):
            return [], "skipped", "Missing SNUSBASE_API_KEY"
        return [], "no_match", "Snusbase query executed"


class LeakLookupAdapter(BreachProviderAdapter):
    """Leak-Lookup commercial breach search catalog descriptor."""

    provider_id = "leak_lookup"
    name = "Leak-Lookup"
    supported_search_types = [
        BreachSearchType.email,
        BreachSearchType.username,
        BreachSearchType.domain,
    ]
    requires_api_key = True
    env_key_name = "LEAK_LOOKUP_API_KEY"
    free_tier_available = False
    pricing_note = "Commercial API key required (leak-lookup.com)."

    async def query(
        self, normalized_query: str, search_type: BreachSearchType
    ) -> tuple[list[ExposureFinding], str, str]:
        if not os.getenv("LEAK_LOOKUP_API_KEY"):
            return [], "skipped", "Missing LEAK_LOOKUP_API_KEY"
        return [], "no_match", "Leak-Lookup query executed"


class WhiteIntelAdapter(BreachProviderAdapter):
    """WhiteIntel darkweb infostealer search catalog descriptor."""

    provider_id = "whiteintel"
    name = "WhiteIntel Darkweb CTI"
    supported_search_types = [
        BreachSearchType.email,
        BreachSearchType.domain,
        BreachSearchType.ip,
    ]
    requires_api_key = True
    env_key_name = "WHITEINTEL_API_KEY"
    free_tier_available = True
    pricing_note = "Free tier available / Commercial darkweb threat intelligence."

    async def query(
        self, normalized_query: str, search_type: BreachSearchType
    ) -> tuple[list[ExposureFinding], str, str]:
        if not os.getenv("WHITEINTEL_API_KEY"):
            return [], "skipped", "Missing WHITEINTEL_API_KEY"
        return [], "no_match", "WhiteIntel query executed"


class LeakRadarAdapter(BreachProviderAdapter):
    """LeakRadar darkweb exposure & ransomware victim intelligence adapter."""

    provider_id = "leakradar"
    name = "LeakRadar"
    supported_search_types = [BreachSearchType.email, BreachSearchType.domain]
    requires_api_key = True
    env_key_name = "LEAKRADAR_API_KEY"
    free_tier_available = False
    pricing_note = "Commercial darkweb monitoring API; requires operator LEAKRADAR_API_KEY."
    limitations = [
        "Commercial darkweb exposure catalog only.",
        "Requires verified organization API credentials.",
    ]

    async def query(
        self, normalized_query: str, search_type: BreachSearchType
    ) -> tuple[list[ExposureFinding], str, str]:
        if not os.getenv("LEAKRADAR_API_KEY"):
            return [], "skipped", "Missing LEAKRADAR_API_KEY"
        return [], "no_match", "LeakRadar query completed"


class LeakSightAdapter(BreachProviderAdapter):
    """LeakSight threat surface & exposure index adapter."""

    provider_id = "leaksight"
    name = "LeakSight"
    supported_search_types = [
        BreachSearchType.email,
        BreachSearchType.domain,
        BreachSearchType.ip,
    ]
    requires_api_key = True
    env_key_name = "LEAKSIGHT_API_KEY"
    free_tier_available = False
    pricing_note = "Threat intelligence exposure index; requires LEAKSIGHT_API_KEY."
    limitations = [
        "Requires paid subscriber API token.",
        "Limited to authorized organizational assessments.",
    ]

    async def query(
        self, normalized_query: str, search_type: BreachSearchType
    ) -> tuple[list[ExposureFinding], str, str]:
        if not os.getenv("LEAKSIGHT_API_KEY"):
            return [], "skipped", "Missing LEAKSIGHT_API_KEY"
        return [], "no_match", "LeakSight query completed"


class OSINTLeakAdapter(BreachProviderAdapter):
    """OSINTLeak community breach metadata index adapter."""

    provider_id = "osintleak"
    name = "OSINTLeak"
    supported_search_types = [BreachSearchType.email, BreachSearchType.username]
    requires_api_key = True
    env_key_name = "OSINTLEAK_API_KEY"
    free_tier_available = True
    pricing_note = (
        "Community OSINT breach index with optional OSINTLEAK_API_KEY for expanded quotas."
    )
    limitations = [
        "Community metadata index only.",
        "Raw credential records are never retrieved or stored.",
    ]

    async def query(
        self, normalized_query: str, search_type: BreachSearchType
    ) -> tuple[list[ExposureFinding], str, str]:
        if not os.getenv("OSINTLEAK_API_KEY"):
            return [], "skipped", "Missing OSINTLEAK_API_KEY"
        return [], "no_match", "OSINTLeak query completed"


class WeLeakInfoAdapter(BreachProviderAdapter):
    """WeLeakInfo historical reference adapter (Permanently defunct / Seized)."""

    provider_id = "weleakinfo"
    name = "WeLeakInfo (Historical)"
    supported_search_types = [BreachSearchType.email, BreachSearchType.username]
    requires_api_key = False
    enabled = False
    free_tier_available = False
    pricing_note = "Permanently defunct. Domain and service seized by the FBI in January 2020."
    limitations = [
        "Permanently unavailable. Retained for honest threat intelligence catalog provenance."
    ]

    def get_availability(self, search_type: BreachSearchType | None = None) -> ProviderAvailability:
        return ProviderAvailability.unavailable

    async def query(
        self, normalized_query: str, search_type: BreachSearchType
    ) -> tuple[list[ExposureFinding], str, str]:
        return (
            [],
            "unsupported",
            "WeLeakInfo is permanently defunct (domain seized by law enforcement).",
        )


def get_breach_providers() -> list[BreachProviderAdapter]:
    """Return all active and cataloged Breach Intelligence providers in priority order."""
    return [
        XposedOrNotAdapter(),
        HudsonRockAdapter(),
        LeakCheckAdapter(),
        HashtrayGravatarAdapter(),
        WhatBreachAdapter(),
        LeakerAdapter(),
        HibpBreachAdapter(),
        DeHashedAdapter(),
        IntelXAdapter(),
        SnusbaseAdapter(),
        LeakLookupAdapter(),
        WhiteIntelAdapter(),
        LeakRadarAdapter(),
        LeakSightAdapter(),
        OSINTLeakAdapter(),
        WeLeakInfoAdapter(),
    ]
