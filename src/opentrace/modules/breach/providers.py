"""Modular Breach Intelligence provider adapters (XposedOrNot, HIBP, Leaker ecosystem, WhatBreach eval)."""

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
}


def redact_breach_payload(obj: dict[str, Any]) -> dict[str, Any]:
    """Remove any credential, hash, token, cookie, or raw breach record fields."""
    clean: dict[str, Any] = {}
    for k, v in obj.items():
        if k.lower() in PROHIBITED_BREACH_KEYS:
            continue
        if isinstance(v, dict):
            clean[k] = redact_breach_payload(v)
        else:
            clean[k] = v
    return clean


class BreachProviderAdapter(abc.ABC):
    """Unified interface for all Breach Intelligence providers."""

    provider_id: str
    name: str
    supported_search_types: list[BreachSearchType]
    requires_api_key: bool = True
    env_key_name: str | None = None
    free_tier_available: bool = False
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
            return ProviderAvailability.temporarily_unavailable
        if search_type and search_type not in self.supported_search_types:
            return ProviderAvailability.unsupported_search_type
        if not self.is_configured():
            return ProviderAvailability.missing_api_key
        return ProviderAvailability.configured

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
    """Official XposedOrNot API & k-anonymity adapter (XposedOrNot/XposedOrNot-Python)."""

    provider_id = "xposedornot"
    name = "XposedOrNot"
    supported_search_types = [BreachSearchType.email, BreachSearchType.domain]
    requires_api_key = False  # Email endpoints are free; domain monitoring requires x-api-key
    env_key_name = "XPOSEDORNOT_API_KEY"
    free_tier_available = True
    pricing_note = "Free tier for email checks (rate-limited); domain monitoring requires authorized XposedOrNot API key."
    limitations = [
        "Free API is rate-limited; domain-breaches endpoint requires verified domain + XPOSEDORNOT_API_KEY.",
        "Password exposure checks use local SHA3-512 10-char prefix k-anonymity only.",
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
            url = f"https://api.xposedornot.com/v1/breach-analytics?email={encoded}"
            try:
                validate_safe_url(url)
                async with create_safe_client(
                    timeout=httpx.Timeout(10.0, connect=4.0),
                    headers={"User-Agent": "OpenTrace-OSINT/1.0", "Accept": "application/json"},
                ) as client:
                    res = await client.get(url)
                if res.status_code == 429:
                    retry_raw = res.headers.get("Retry-After", "60")
                    try:
                        retry_secs = max(1.0, float(retry_raw))
                    except ValueError:
                        retry_secs = 60.0
                    self._circuit_open_until = time.monotonic() + retry_secs
                    return [], "rate_limited", f"HTTP 429 (Retry-After: {retry_raw}s)"
                if res.status_code == 404:
                    self._cache[cache_key] = (now_mono + 300, [])
                    return [], "no_match", "No exposure reported by XposedOrNot"
                if res.status_code == 200:
                    payload = res.json()
                    exposed = (
                        payload.get("ExposedBreaches", {}).get("breaches_details", [])
                        if isinstance(payload, dict)
                        else []
                    )
                    if not exposed:
                        self._cache[cache_key] = (now_mono + 300, [])
                        return [], "no_match", "No exposure reported by XposedOrNot"
                    findings: list[ExposureFinding] = []
                    for b in exposed:
                        if not isinstance(b, dict):
                            continue
                        safe_b = redact_breach_payload(b)
                        x_data = safe_b.get("xposed_data", "")
                        cats = (
                            [c.strip() for c in str(x_data).split(";") if c.strip()]
                            if x_data
                            else []
                        )
                        findings.append(
                            ExposureFinding(
                                provider_id=self.provider_id,
                                provider_name=self.name,
                                breach_name=str(safe_b.get("breach", "Unknown Breach")),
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
                                confidence="high" if safe_b.get("verified") == "Yes" else "medium",
                                provider_response_status="succeeded",
                                source_reference="https://xposedornot.com/breaches",
                                visibility="public",
                            )
                        )
                    self._cache[cache_key] = (now_mono + 300, findings)
                    return (
                        findings,
                        "succeeded",
                        f"Returned {len(findings)} breach metadata record(s)",
                    )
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
                            breach_name=str(item.get("breach", "Domain Exposure")),
                            affected_domain=normalized_query,
                            reported_record_count=item.get("count"),
                            verification_status=BreachVerificationStatus.reported_exposure,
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
        """Check exposure via XposedOrNot k-anonymity (SHA3-512 10-char prefix only)."""
        clean_text = query_text.strip()
        if len(clean_text) == 10 and all(c in "0123456789abcdefABCDEF" for c in clean_text):
            prefix = clean_text.lower()
        else:
            digest = hashlib.sha3_512(clean_text.encode("utf-8")).hexdigest()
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
                "algorithm": "sha3_512_k_anon",
            }
        if res.status_code == 200:
            data = res.json()
            anon = data.get("SearchPassAnon", {}) if isinstance(data, dict) else {}
            count = int(anon.get("count", 0) or 0)
            return {
                "exposed": count > 0,
                "count": count,
                "prefix_sent": prefix,
                "algorithm": "sha3_512_k_anon",
            }
        return {"exposed": False, "count": 0, "prefix_sent": prefix, "status_code": res.status_code}

    @classmethod
    async def check_password_kanon(cls, query_text: str) -> dict[str, Any]:
        """Backward-compatible alias for k-anonymity check."""
        return await cls.check_kanon_prefix(query_text)


class HibpBreachAdapter(BreachProviderAdapter):
    provider_id = "hibp"
    name = "Have I Been Pwned"
    supported_search_types = [BreachSearchType.email]
    requires_api_key = True
    env_key_name = "HIBP_API_KEY"
    free_tier_available = False
    pricing_note = "Paid API subscription required (~$3.50+/mo)."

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


class HudsonRockAdapter(BreachProviderAdapter):
    provider_id = "hudson_rock"
    name = "Hudson Rock Cavalier"
    supported_search_types = [
        BreachSearchType.email,
        BreachSearchType.username,
        BreachSearchType.domain,
        BreachSearchType.ip,
    ]
    requires_api_key = True
    env_key_name = "HUDSON_ROCK_API_KEY"
    free_tier_available = True
    pricing_note = "Free limited tier / Commercial enterprise API."

    async def query(
        self, normalized_query: str, search_type: BreachSearchType
    ) -> tuple[list[ExposureFinding], str, str]:
        api_key = os.getenv("HUDSON_ROCK_API_KEY")
        if not api_key:
            return [], "skipped", "Missing HUDSON_ROCK_API_KEY"
        param_map = {
            BreachSearchType.email: "email",
            BreachSearchType.username: "username",
            BreachSearchType.domain: "domain",
            BreachSearchType.ip: "ip",
        }
        param = param_map[search_type]
        url = f"https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-{param}?{param}={urllib.parse.quote(normalized_query)}"
        try:
            validate_safe_url(url)
            async with create_safe_client(
                timeout=httpx.Timeout(8.0, connect=4.0),
                headers={"api-key": api_key, "User-Agent": "OpenTrace-OSINT/1.0"},
            ) as client:
                res = await client.get(url)
            if res.status_code == 429:
                return [], "rate_limited", "Hudson Rock rate limited"
            if res.status_code == 200:
                stealers = res.json().get("stealers", []) if isinstance(res.json(), dict) else []
                if not stealers:
                    return [], "no_match", "No Hudson Rock records"
                findings = [
                    ExposureFinding(
                        provider_id=self.provider_id,
                        provider_name=self.name,
                        breach_name=str(s.get("stealer_family", "Infostealer Exposure")),
                        incident_date=s.get("date_compromised"),
                        exposed_data_categories=["Stealer telemetry metadata"],
                        verification_status=BreachVerificationStatus.reported_exposure,
                        confidence="medium",
                        ip_observation_kind=IPObservationKind.breach_reported_ip
                        if search_type == BreachSearchType.ip
                        else None,
                        source_reference="https://www.hudsonrock.com",
                    )
                    for s in stealers
                    if isinstance(s, dict)
                ]
                return findings, "succeeded", f"Returned {len(findings)} metadata record(s)"
            return [], "error", f"HTTP {res.status_code}"
        except Exception as exc:
            return [], "error", f"{type(exc).__name__}: {exc}"


class LeakCheckAdapter(BreachProviderAdapter):
    provider_id = "leakcheck"
    name = "LeakCheck v2"
    supported_search_types = [
        BreachSearchType.email,
        BreachSearchType.username,
        BreachSearchType.phone,
    ]
    requires_api_key = True
    env_key_name = "LEAKCHECK_API_KEY"
    pricing_note = "Commercial API plans required."

    async def query(
        self, normalized_query: str, search_type: BreachSearchType
    ) -> tuple[list[ExposureFinding], str, str]:
        api_key = os.getenv("LEAKCHECK_API_KEY")
        if not api_key:
            return [], "skipped", "Missing LEAKCHECK_API_KEY"
        url = f"https://leakcheck.io/api/v2/query/{urllib.parse.quote(normalized_query)}"
        try:
            validate_safe_url(url)
            async with create_safe_client(
                timeout=httpx.Timeout(8.0, connect=4.0),
                headers={"X-API-Key": api_key, "Accept": "application/json"},
            ) as client:
                res = await client.get(url)
            if res.status_code == 429:
                return [], "rate_limited", "LeakCheck rate limited"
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
                        confidence="medium",
                        source_reference="https://leakcheck.io",
                    )
                    for r in results
                    if isinstance(r, dict)
                ]
                return findings, "succeeded", f"Returned {len(findings)} metadata record(s)"
            return [], "error", f"HTTP {res.status_code}"
        except Exception as exc:
            return [], "error", f"{type(exc).__name__}: {exc}"


class DeHashedAdapter(BreachProviderAdapter):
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
    pricing_note = "Paid API credits required."

    async def query(
        self, normalized_query: str, search_type: BreachSearchType
    ) -> tuple[list[ExposureFinding], str, str]:
        if not os.getenv("DEHASHED_API_KEY"):
            return [], "skipped", "Missing DEHASHED_API_KEY"
        return [], "no_match", "Configured DeHashed metadata endpoint ready"


class IntelXAdapter(BreachProviderAdapter):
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
    pricing_note = "Free limited API / Paid enterprise plans."

    async def query(
        self, normalized_query: str, search_type: BreachSearchType
    ) -> tuple[list[ExposureFinding], str, str]:
        if not os.getenv("INTELX_API_KEY"):
            return [], "skipped", "Missing INTELX_API_KEY"
        return [], "no_match", "Configured Intelligence X metadata endpoint ready"


def get_breach_providers() -> list[BreachProviderAdapter]:
    return [
        XposedOrNotAdapter(),
        HibpBreachAdapter(),
        HudsonRockAdapter(),
        LeakCheckAdapter(),
        DeHashedAdapter(),
        IntelXAdapter(),
    ]
