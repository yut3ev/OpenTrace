"""Orchestrator for Breach Intelligence & Exposure Analysis."""

from __future__ import annotations

import asyncio
import csv
import html
import io
import ipaddress
import json
import re
import time
from typing import Any

from opentrace.modules.breach.models import (
    BreachIncident,
    BreachProvider,
    BreachSearch,
    BreachSearchProviderRun,
    BreachSearchRequest,
    BreachSearchType,
    BreachSourceReference,
    BreachVerificationStatus,
    ExposureFinding,
    ProviderAvailability,
    compute_search_hmac,
    mask_identifier,
)
from opentrace.modules.breach.providers import (
    BreachProviderAdapter,
    XposedOrNotAdapter,
    get_breach_providers,
)

_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
_E164_RE = re.compile(r"^\+[1-9]\d{6,14}$")
_USERNAME_RE = re.compile(r"^[A-Za-z0-9._\-@+]{2,64}$")
_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _csv_safe(value: Any) -> str:
    text = str(value if value is not None else "")
    if text.startswith(_CSV_FORMULA_PREFIXES):
        return f"'{text}"
    return text


def _normalize_phone(raw: str) -> str:
    cleaned = re.sub(r"[\s\-().]", "", raw.strip())
    try:
        import phonenumbers  # lazy import to avoid Windows geocoder MemoryError at import time

        parsed = phonenumbers.parse(cleaned, None)
        if not phonenumbers.is_valid_number(parsed):
            raise ValueError("Phone number is not a valid international E.164 number.")
        return phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)
    except ImportError:
        if not _E164_RE.match(cleaned):
            raise ValueError("Phone number must be in E.164 format (e.g. +14155552671).") from None
        return cleaned
    except ValueError:
        raise
    except Exception as exc:
        raise ValueError(f"Invalid phone number: {exc}") from exc


def validate_and_normalize(
    request: BreachSearchRequest,
) -> tuple[str, int | None, list[str]]:
    """Validate and normalize search input by type.

    Returns (normalized_query, ip_version, warnings).
    """
    raw = request.query.strip()
    if not raw:
        raise ValueError("Search query cannot be empty.")

    warnings: list[str] = []
    ip_version: int | None = None

    if request.search_type == BreachSearchType.email:
        normalized = raw.lower()
        if not _EMAIL_RE.match(normalized):
            raise ValueError("Invalid email address format.")
        return normalized, None, warnings

    if request.search_type == BreachSearchType.username:
        if not _USERNAME_RE.match(raw):
            raise ValueError("Username must be 2-64 valid characters without spaces.")
        return raw, None, warnings

    if request.search_type == BreachSearchType.name:
        normalized = " ".join(raw.split())
        if len(normalized) < 2:
            raise ValueError("Full name must be at least 2 characters.")
        warnings.append(
            "Name-based matches are heuristic only and are never treated as confirmed identity."
        )
        return normalized, None, warnings

    if request.search_type == BreachSearchType.phone:
        normalized = _normalize_phone(raw)
        return normalized, None, warnings

    if request.search_type == BreachSearchType.ip:
        try:
            addr = ipaddress.ip_address(raw)
        except ValueError as exc:
            raise ValueError("Invalid IPv4 or IPv6 address.") from exc
        if (
            addr.is_private
            or addr.is_loopback
            or addr.is_link_local
            or addr.is_multicast
            or addr.is_reserved
            or addr.is_unspecified
        ):
            raise ValueError(
                "Private, loopback, link-local, multicast, or reserved IP addresses are not permitted."
            )
        ip_version = addr.version
        warnings.append(
            "IP results distinguish public IP reputation from breach-reported IP metadata and never confirm personal identity."
        )
        return str(addr), ip_version, warnings

    if request.search_type == BreachSearchType.domain:
        normalized = raw.lower().rstrip(".")
        if not _DOMAIN_RE.match(normalized):
            raise ValueError("Invalid domain name format.")
        if not request.domain_authorized:
            raise ValueError(
                "Domain breach assessment requires explicit operator authorization (domain_authorized=True)."
            )
        return normalized, None, warnings

    raise ValueError(f"Unsupported search type: {request.search_type}")


def deduplicate_incidents(
    findings: list[ExposureFinding],
    search_type: BreachSearchType,
) -> list[BreachIncident]:
    """Group provider findings into deduplicated BreachIncident records."""
    grouped: dict[tuple[str, str, str], list[ExposureFinding]] = {}
    for finding in findings:
        key = (
            finding.breach_name.strip().lower(),
            (finding.affected_domain or "").strip().lower(),
            (finding.incident_date or "").strip(),
        )
        grouped.setdefault(key, []).append(finding)

    incidents: list[BreachIncident] = []
    for items in grouped.values():
        lead = items[0]
        categories = sorted({cat for item in items for cat in item.exposed_data_categories if cat})
        counts = [
            item.reported_record_count for item in items if item.reported_record_count is not None
        ]
        max_count = max(counts) if counts else None
        unique_providers = {item.provider_id for item in items}

        statuses = {item.verification_status for item in items}
        if search_type == BreachSearchType.name:
            status = BreachVerificationStatus.unverified_claim
            confidence = "low"
        elif (
            BreachVerificationStatus.confirmed_source_match in statuses
            or len(unique_providers) >= 2
        ):
            status = BreachVerificationStatus.confirmed_source_match
            confidence = "high"
        elif BreachVerificationStatus.reported_exposure in statuses:
            status = BreachVerificationStatus.reported_exposure
            confidence = "medium"
        else:
            status = BreachVerificationStatus.unverified_claim
            confidence = "low"

        refs = [
            BreachSourceReference(
                provider_id=item.provider_id,
                provider_name=item.provider_name,
                reference_url=item.source_reference,
                retrieved_at=item.retrieved_at,
            )
            for item in items
        ]
        incidents.append(
            BreachIncident(
                breach_name=lead.breach_name,
                affected_organization=lead.affected_domain,
                affected_domain=lead.affected_domain,
                incident_date=lead.incident_date,
                indexed_date=lead.indexed_date,
                exposed_data_categories=categories,
                reported_record_count=max_count,
                risk_classification=lead.risk_classification,
                verification_status=status,
                confidence=confidence,
                source_references=refs,
            )
        )
    return incidents


class BreachIntelligenceOrchestrator:
    """Coordinates provider capability checks, concurrent queries, deduplication, and persistence."""

    def __init__(
        self,
        storage: Any | None = None,
        providers: list[BreachProviderAdapter] | None = None,
        provider_timeout_seconds: float = 15.0,
        max_concurrency: int = 4,
    ) -> None:
        self.storage = storage
        self._providers = providers if providers is not None else get_breach_providers()
        self._timeout = provider_timeout_seconds
        self._max_concurrency = max_concurrency

    def list_providers(self) -> list[BreachProvider]:
        return [adapter.descriptor() for adapter in self._providers]

    async def search(
        self,
        request: BreachSearchRequest,
        user_id: str | None = None,
    ) -> BreachSearch:
        normalized, ip_version, warnings = validate_and_normalize(request)
        masked = mask_identifier(normalized, request.search_type)
        query_hmac = compute_search_hmac(normalized, request.search_type)

        selected = self._providers
        if request.providers:
            wanted = {p.strip().lower() for p in request.providers if p.strip()}
            selected = [p for p in self._providers if p.provider_id.lower() in wanted]

        semaphore = asyncio.Semaphore(self._max_concurrency)

        async def _run_provider(
            adapter: BreachProviderAdapter,
        ) -> tuple[BreachSearchProviderRun, list[ExposureFinding]]:
            availability = adapter.get_availability(request.search_type)
            if availability == ProviderAvailability.unsupported_search_type:
                return (
                    BreachSearchProviderRun(
                        provider_id=adapter.provider_id,
                        provider_name=adapter.name,
                        status="unsupported",
                        availability=availability,
                        reason=f"{adapter.name} does not support {request.search_type.value} searches.",
                    ),
                    [],
                )
            if availability in (
                ProviderAvailability.missing_api_key,
                ProviderAvailability.disabled,
                ProviderAvailability.temporarily_unavailable,
            ):
                return (
                    BreachSearchProviderRun(
                        provider_id=adapter.provider_id,
                        provider_name=adapter.name,
                        status="skipped",
                        availability=availability,
                        reason=f"Provider {availability.value}",
                    ),
                    [],
                )

            t0 = time.monotonic()
            try:
                async with semaphore:
                    findings, status, reason = await asyncio.wait_for(
                        adapter.query(normalized, request.search_type),
                        timeout=self._timeout,
                    )
            except TimeoutError:
                elapsed = round((time.monotonic() - t0) * 1000.0, 2)
                return (
                    BreachSearchProviderRun(
                        provider_id=adapter.provider_id,
                        provider_name=adapter.name,
                        status="error",
                        availability=ProviderAvailability.temporarily_unavailable,
                        reason=f"Provider timed out after {self._timeout:.1f}s",
                        duration_ms=elapsed,
                    ),
                    [],
                )
            except Exception as exc:
                elapsed = round((time.monotonic() - t0) * 1000.0, 2)
                return (
                    BreachSearchProviderRun(
                        provider_id=adapter.provider_id,
                        provider_name=adapter.name,
                        status="error",
                        availability=ProviderAvailability.temporarily_unavailable,
                        reason=str(exc),
                        duration_ms=elapsed,
                    ),
                    [],
                )

            elapsed = round((time.monotonic() - t0) * 1000.0, 2)
            if request.search_type == BreachSearchType.name:
                for f in findings:
                    f.is_identity_confirmed = False
                    f.confidence = "low"
                    f.verification_status = BreachVerificationStatus.unverified_claim

            run_avail = (
                ProviderAvailability.rate_limited
                if status == "rate_limited"
                else ProviderAvailability.operational
            )
            return (
                BreachSearchProviderRun(
                    provider_id=adapter.provider_id,
                    provider_name=adapter.name,
                    status=status,
                    availability=run_avail,
                    reason=reason,
                    findings_count=len(findings),
                    duration_ms=elapsed,
                ),
                findings,
            )

        results = await asyncio.gather(*[_run_provider(p) for p in selected])
        provider_runs = [r[0] for r in results]
        all_findings = [f for _, flist in results for f in flist]

        supported_count = sum(1 for r in provider_runs if r.status != "unsupported")
        if supported_count == 0:
            warnings.append(
                f"No registered provider supports search type '{request.search_type.value}'."
            )
        elif all(r.status in ("skipped", "unsupported") for r in provider_runs):
            warnings.append("All compatible providers were skipped (missing API keys or disabled).")

        incidents = deduplicate_incidents(all_findings, request.search_type)
        successful = sum(1 for r in provider_runs if r.status in ("succeeded", "no_match"))
        failed = sum(1 for r in provider_runs if r.status in ("error", "rate_limited"))

        active_runs = [r for r in provider_runs if r.status != "unsupported"]
        if incidents:
            if any(r.status in ("error", "rate_limited") for r in active_runs):
                exec_state = "partial"
            else:
                exec_state = "completed_found"
        elif supported_count == 0:
            exec_state = "completed_no_compatible"
        elif all(r.status == "skipped" for r in active_runs):
            exec_state = "completed_no_compatible"
        elif active_runs and all(r.status == "rate_limited" for r in active_runs):
            exec_state = "completed_rate_limited"
        elif active_runs and all(r.status in ("error", "rate_limited") for r in active_runs):
            exec_state = "completed_all_failed"
        else:
            exec_state = "completed_no_exposure"

        search = BreachSearch(
            user_id=user_id,
            masked_query=masked,
            query_hmac=query_hmac,
            search_type=request.search_type,
            normalized_query=masked,
            ip_version=ip_version,
            authorization_scope=(
                "authorized_organizational"
                if request.search_type == BreachSearchType.domain and request.domain_authorized
                else "public_personal"
            ),
            authorization_purpose=request.authorization_purpose,
            status="completed",
            execution_state=exec_state,
            providers_queried=len(provider_runs),
            successful_providers=successful,
            failed_providers=failed,
            provider_runs=provider_runs,
            incidents=incidents,
            findings=all_findings,
            warnings=warnings,
        )

        if self.storage is not None:
            await self.storage.save_breach_search(search)

        return search

    async def check_kanon_prefix(self, query_text: str) -> dict[str, Any]:
        adapter = next(
            (p for p in self._providers if isinstance(p, XposedOrNotAdapter)),
            XposedOrNotAdapter(),
        )
        return await adapter.check_kanon_prefix(query_text)

    async def check_password_kanon(self, query_text: str) -> dict[str, Any]:
        return await self.check_kanon_prefix(query_text)

    async def get_search(self, search_id: str) -> BreachSearch | None:
        if self.storage is None:
            return None
        raw = await self.storage.get_breach_search(search_id)
        if raw is None:
            return None
        return raw if isinstance(raw, BreachSearch) else BreachSearch.model_validate(raw)

    async def list_searches(
        self, user_id: str | None = None, limit: int = 50
    ) -> list[BreachSearch]:
        if self.storage is None:
            return []
        rows = await self.storage.list_breach_searches(user_id=user_id, limit=limit)
        return [r if isinstance(r, BreachSearch) else BreachSearch.model_validate(r) for r in rows]

    def render_export(self, search: BreachSearch, fmt: str) -> tuple[str, str]:
        """Render a BreachSearch export as (content, media_type)."""
        fmt_lower = fmt.strip().lower()
        if fmt_lower == "json":
            return json.dumps(search.model_dump(mode="json"), indent=2), "application/json"

        if fmt_lower == "csv":
            buf = io.StringIO()
            writer = csv.writer(buf)
            writer.writerow(
                [
                    "incident_id",
                    "breach_name",
                    "affected_domain",
                    "incident_date",
                    "verification_status",
                    "confidence",
                    "reported_record_count",
                    "exposed_data_categories",
                    "sources",
                ]
            )
            for inc in search.incidents:
                writer.writerow(
                    [
                        _csv_safe(inc.incident_id),
                        _csv_safe(inc.breach_name),
                        _csv_safe(inc.affected_domain or ""),
                        _csv_safe(inc.incident_date or ""),
                        _csv_safe(inc.verification_status.value),
                        _csv_safe(inc.confidence),
                        _csv_safe(inc.reported_record_count or ""),
                        _csv_safe("; ".join(inc.exposed_data_categories)),
                        _csv_safe("; ".join(ref.provider_name for ref in inc.source_references)),
                    ]
                )
            return buf.getvalue(), "text/csv"

        if fmt_lower == "html":
            rows_html = "".join(
                f"<tr>"
                f"<td>{html.escape(inc.breach_name)}</td>"
                f"<td>{html.escape(inc.affected_domain or '-')}</td>"
                f"<td>{html.escape(inc.incident_date or '-')}</td>"
                f"<td>{html.escape(inc.verification_status.value)}</td>"
                f"<td>{html.escape(inc.confidence)}</td>"
                f"<td>{html.escape(', '.join(inc.exposed_data_categories))}</td>"
                f"</tr>"
                for inc in search.incidents
            )
            doc = (
                "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>"
                f"<title>OpenTrace Breach Report - {html.escape(search.search_id)}</title>"
                "<style>body{font-family:system-ui,sans-serif;margin:24px;color:#111}"
                "table{border-collapse:collapse;width:100%}th,td{border:1px solid #ccc;padding:8px;text-align:left}"
                "th{background:#f4f4f4}</style></head><body>"
                f"<h1>OpenTrace Breach Intelligence Report</h1>"
                f"<p><strong>Search ID:</strong> {html.escape(search.search_id)} | "
                f"<strong>Type:</strong> {html.escape(search.search_type.value)} | "
                f"<strong>Target:</strong> {html.escape(search.masked_query)}</p>"
                f"<p><strong>Incidents:</strong> {len(search.incidents)} | "
                f"<strong>Providers Queried:</strong> {search.providers_queried}</p>"
                "<table><thead><tr><th>Breach</th><th>Domain</th><th>Date</th>"
                "<th>Verification</th><th>Confidence</th><th>Exposed Categories</th></tr></thead>"
                f"<tbody>{rows_html}</tbody></table></body></html>"
            )
            return doc, "text/html"

        raise ValueError(f"Unsupported export format: {fmt}")
