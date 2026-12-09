"""Native OpenTrace single-engine provider powered by the pinned Maigret dataset.

Reuses OpenTrace's SSRF-hardened async HTTP client, connection pooling, bounded
concurrency, per-domain rate limits & circuit breakers, honest 9-state classification,
and profile metadata extraction (`user_id`, `language`, `country`, `bio_links`).
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote, urlsplit

import httpx

from opentrace.api.schemas.common import (
    Confidence,
    FindingStatus,
    SourceStatus,
    TargetType,
    VerificationStatus,
)
from opentrace.core.errors import ValidationError
from opentrace.core.evidence import compute_evidence_hash
from opentrace.core.ssrf import create_safe_client, validate_safe_url_async
from opentrace.modules.base import ModuleMetadata, OSINTModule
from opentrace.modules.usernames.maigret_catalog import (
    MaigretCatalogSite,
    MaigretDatasetCatalog,
    extract_maigret_profile_metadata,
    get_maigret_catalog,
)
from opentrace.modules.usernames.sherlock_engine import (
    _CAPTCHA_OR_ANTIBOT_MARKERS,
    _DEFAULT_BROWSER_HEADERS,
    _LOGIN_BODY_MARKERS,
    _RATE_LIMIT_MARKERS,
    _SOFT_404_MARKERS,
    _canonical_url_norm,
    _decode_bounded_text,
    _extract_title,
    _looks_like_homepage_redirect,
    _looks_like_login_redirect,
    normalize_sherlock_username,
)

logger = logging.getLogger("opentrace.modules.usernames.maigret_engine_provider")

MAIGRET_ENGINE_ID = "username.maigret_engine"

_MAIGRET_SITE_HEALTH: dict[str, dict[str, str | None]] = {}
_LAST_MAIGRET_REPORTS: dict[str, dict[str, Any]] = {}


def get_maigret_site_health_state(source_id: str) -> dict[str, str | None]:
    """Return cached health-check timestamp and status for a Maigret site."""
    return _MAIGRET_SITE_HEALTH.get(
        source_id,
        {"last_health_check_time": None, "last_execution_status": None},
    )


def get_last_maigret_report(investigation_id: str) -> dict[str, Any] | None:
    """Return latest recorded Maigret execution summary for an investigation."""
    return _LAST_MAIGRET_REPORTS.get(investigation_id)


def _sub_username(template: str, encoded_username: str) -> str:
    return (
        template.replace("{username}", encoded_username)
        .replace("{account}", encoded_username)
        .replace("{}", encoded_username)
    )


def _sub_payload(payload: Any, raw_username: str) -> Any:
    if isinstance(payload, str):
        return (
            payload.replace("{username}", raw_username)
            .replace("{account}", raw_username)
            .replace("{}", raw_username)
        )
    if isinstance(payload, dict):
        return {k: _sub_payload(v, raw_username) for k, v in payload.items()}
    if isinstance(payload, list):
        return [_sub_payload(v, raw_username) for v in payload]
    return payload


@dataclass(slots=True)
class MaigretSiteCheckResult:
    """Normalized check outcome + extracted profile attributes for a Maigret site."""

    source_id: str
    site_name: str
    category: str
    category_source: str
    category_inferred: bool
    nsfw: bool
    is_engine_based: bool
    overlaps_sherlock: bool
    overlaps_whatsmyname: bool
    status: str
    username: str
    canonical_url: str
    probe_url: str
    http_status: int | None
    validation_rule: str
    evidence_summary: str
    confidence: str
    verification_status: str
    timestamp: str
    duration_ms: float
    url_verification_status: str = "unverified"
    matched_title: str | None = None
    extracted_metadata: dict[str, Any] = field(default_factory=dict)
    site_region: str | None = None

    def to_summary_dict(self) -> dict[str, Any]:
        return {
            "source_id": self.source_id,
            "site_name": self.site_name,
            "category": self.category,
            "category_source": self.category_source,
            "category_inferred": self.category_inferred,
            "nsfw": self.nsfw,
            "is_engine_based": self.is_engine_based,
            "status": self.status,
            "profile_url": self.canonical_url,
            "probe_url": self.probe_url,
            "http_status": self.http_status,
            "validation_rule": self.validation_rule,
            "evidence_summary": self.evidence_summary,
            "confidence": self.confidence,
            "verification_status": self.verification_status,
            "url_verification_status": self.url_verification_status,
            "extracted_metadata": self.extracted_metadata,
            "timestamp": self.timestamp,
            "duration_ms": self.duration_ms,
        }


@dataclass(slots=True)
class MaigretExecutionReport:
    """Granular accounting report for a Maigret engine sweep."""

    engine_id: str
    username: str
    upstream_commit_sha: str
    dataset_version: str
    dataset_sha256: str
    total_imported: int
    enabled_sites: int
    eligible_for_investigation: int
    excluded_overlaps: int
    attempted: int = 0
    remaining: int = 0
    successful: int = 0
    found: int = 0
    not_found: int = 0
    inconclusive: int = 0
    rate_limited: int = 0
    blocked: int = 0
    timeout: int = 0
    unavailable: int = 0
    error: int = 0
    skipped: int = 0
    profiles_with_extracted_metadata: int = 0
    resumed_from_checkpoint: int = 0
    cancelled: bool = False
    duration_ms: float = 0.0
    dedup_overlaps: bool = True
    include_engines: bool = False
    include_nsfw: bool = False
    completed_source_ids: list[str] = field(default_factory=list)
    site_results: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def classify_maigret_response(
    site: MaigretCatalogSite,
    username: str,
    profile_url: str,
    probe_url: str,
    response: httpx.Response,
    duration_ms: float,
    timestamp: str,
) -> MaigretSiteCheckResult:
    """Classify an HTTP response via Maigret absenceStrs/presenseStrs/errors & extract metadata."""
    status_code = int(response.status_code)
    final_url = str(response.url)
    body_text = "" if site.request_method == "HEAD" else _decode_bounded_text(response)
    lower_body = body_text.lower()
    page_title = _extract_title(body_text) if body_text else ""
    lower_title = page_title.lower()
    lower_user = username.lower()

    def _make(
        st: str,
        rule: str,
        evidence: str,
        *,
        conf: str = Confidence.none.value,
        verif: str = VerificationStatus.unverified.value,
        url_verif: str = "unverified",
        meta: dict[str, Any] | None = None,
    ) -> MaigretSiteCheckResult:
        return MaigretSiteCheckResult(
            source_id=site.source_id,
            site_name=site.site_name,
            category=site.category,
            category_source=site.category_source,
            category_inferred=site.category_inferred,
            nsfw=site.nsfw,
            is_engine_based=site.is_engine_based,
            overlaps_sherlock=site.overlaps_sherlock,
            overlaps_whatsmyname=site.overlaps_whatsmyname,
            status=st,
            username=username,
            canonical_url=profile_url,
            probe_url=probe_url,
            http_status=status_code,
            validation_rule=rule,
            evidence_summary=evidence,
            confidence=conf,
            verification_status=verif,
            url_verification_status=url_verif,
            timestamp=timestamp,
            duration_ms=duration_ms,
            matched_title=page_title or None,
            extracted_metadata=meta or {},
            site_region=site.site_country,
        )

    # 1. Explicit Maigret `errors` map (site-defined IP ban / flood control / block strings)
    for err_str, err_reason in site.errors_map.items():
        if err_str and err_str in body_text:
            low_reason = err_reason.lower()
            st = "rate_limited" if "flood" in low_reason or "rate" in low_reason else "blocked"
            return _make(
                st,
                f"maigret_error({err_reason[:40]})",
                f"{site.site_name} triggered site error rule: {err_reason} (HTTP {status_code}).",
                url_verif=st,
            )

    # 2. Rate limiting
    if status_code == 429 or any(marker in lower_body for marker in _RATE_LIMIT_MARKERS):
        return _make(
            "rate_limited",
            f"rate_limit(http={status_code})",
            f"{site.site_name} rate-limited probe request (HTTP {status_code}).",
            url_verif="rate_limited",
        )

    # 3. Anti-bot / CAPTCHA / Cloudflare challenge
    if any(marker in lower_body for marker in _CAPTCHA_OR_ANTIBOT_MARKERS):
        return _make(
            "blocked",
            "anti_bot_captcha_guard",
            f"{site.site_name} returned a CAPTCHA or WAF challenge (HTTP {status_code}).",
            url_verif="captcha_blocked",
        )

    # 4. Login wall
    if status_code == 401 or _looks_like_login_redirect(final_url):
        return _make(
            "blocked",
            f"login_wall(http={status_code})",
            f"{site.site_name} requires authentication ({final_url}).",
            url_verif="login_required",
        )

    # 5. Server unavailable
    if status_code >= 500:
        return _make(
            "unavailable",
            f"server_unavailable(http={status_code})",
            f"{site.site_name} returned upstream server error HTTP {status_code}.",
            url_verif="unavailable",
        )

    # 6. Access denied unless ignore403 + explicit positive presense check permits inspection
    if status_code == 403 and not site.ignore_403:
        return _make(
            "blocked",
            "http_403_access_denied",
            f"{site.site_name} denied access with HTTP 403.",
            url_verif="blocked",
        )

    # 7. Absence string match always indicates not_found when explicit
    matched_abs = next((s for s in site.absence_strs if s and s in body_text), None)
    if matched_abs is None:
        matched_abs = next(
            (s for s in site.absence_strs if s and s.lower() in lower_body),
            None,
        )
    if matched_abs is not None:
        return _make(
            "not_found",
            f"absenceStrs({matched_abs[:50]})",
            f"{site.site_name} matched absence indicator {matched_abs[:50]!r}.",
            url_verif="not_found",
        )

    # 7.5 Universal soft-404 / shutdown / redirect-drop guard on HTTP 200
    if status_code == 200:
        from opentrace.core.html_extractor import detect_universal_soft_404

        if username.lower() in probe_url.lower() and username.lower() not in final_url.lower():
            return _make(
                "not_found",
                "redirect_dropped_username",
                f"{site.site_name} redirected away from username URL to {final_url}.",
                url_verif="not_found",
            )
        is_u404, u404_reason = detect_universal_soft_404(body_text, username)
        if is_u404:
            return _make(
                "not_found",
                "universal_soft_404_guard",
                f"{site.site_name}: {u404_reason}",
                url_verif="not_found",
            )

    if site.check_type == "response_url":
        if status_code in (404, 410):
            return _make(
                "not_found",
                f"response_url(http={status_code})",
                f"{site.site_name} returned HTTP {status_code}.",
                url_verif="not_found",
            )
        norm_final = _canonical_url_norm(final_url)
        norm_err = _canonical_url_norm(site.error_url or "")
        if norm_err and norm_final.startswith(norm_err):
            return _make(
                "not_found",
                "response_url(matched_errorUrl)",
                f"{site.site_name} redirected to errorUrl ({final_url}).",
                url_verif="not_found",
            )

    if status_code in (404, 410):
        return _make(
            "not_found",
            f"{site.check_type}(http={status_code})",
            f"{site.site_name} returned HTTP {status_code}.",
            url_verif="not_found",
        )

    # 8. Evaluate positive acceptance rules on 2xx (or ignore403 with presense match)
    if 200 <= status_code < 300 or (status_code == 403 and site.ignore_403):
        soft_404 = next((m for m in _SOFT_404_MARKERS if m in lower_title), None)
        if not soft_404 and len(body_text) < 12000:
            soft_404 = next((m for m in _SOFT_404_MARKERS if m in lower_body), None)
        if soft_404:
            return _make(
                "not_found",
                f"soft_404_guard({soft_404})",
                f"{site.site_name} returned HTTP {status_code} with soft-404 marker {soft_404!r}.",
                url_verif="not_found",
            )

        if (
            any(m in lower_body for m in _LOGIN_BODY_MARKERS)
            and lower_user not in lower_title
            and lower_user not in urlsplit(final_url).path.lower()
        ):
            return _make(
                "blocked",
                "login_wall_text_guard",
                f"{site.site_name} rendered a login gate instead of public profile.",
                url_verif="login_required",
            )

        if _looks_like_homepage_redirect(profile_url, probe_url, final_url, site.homepage):
            return _make(
                "inconclusive",
                "generic_homepage_redirect",
                f"{site.site_name} redirected probe URL to generic homepage {final_url}.",
                conf=Confidence.low.value,
                verif=VerificationStatus.candidate.value,
                url_verif="generic_page",
            )

        # For `message` checkType with presenseStrs defined, enforce presence match!
        matched_pres = next((p for p in site.presense_strs if p and p in body_text), None)
        if site.presense_strs and not matched_pres:
            return _make(
                "inconclusive",
                "presenseStrs_unmatched",
                f"{site.site_name} returned HTTP {status_code} without matching required presenseStrs.",
                conf=Confidence.low.value,
                verif=VerificationStatus.candidate.value,
                url_verif="ambiguous",
            )

        # Confirmed account! Extract rich profile metadata (user_id, language, country, bio_links, stats, avatar, etc.)
        content_type = response.headers.get("content-type", "").lower()
        extracted = extract_maigret_profile_metadata(
            body_text,
            final_url,
            site_name=site.site_name,
            url_main=site.homepage,
            response_headers=dict(response.headers),
            is_json=("application/json" in content_type),
        )
        try:
            from opentrace.core.html_extractor import (
                extract_html_metadata,
                extract_json_profile_metadata,
            )

            if "json" in content_type or body_text.lstrip().startswith(("{", "[")):
                deep_meta = extract_json_profile_metadata(
                    response.json(), fallback_url=profile_url, username=username
                )
            else:
                deep_meta = extract_html_metadata(body_text, base_url=profile_url)
            for dk, dv in deep_meta.items():
                if dv is not None and dv != "" and not extracted.get(dk):
                    extracted[dk] = dv
        except Exception:
            pass

        handle_hit = bool(
            lower_user in lower_title
            or lower_user in lower_body[:20000]
            or lower_user in _canonical_url_norm(final_url)
        )
        conf = (
            Confidence.high.value
            if (matched_pres or handle_hit or extracted.get("user_id"))
            else Confidence.medium.value
        )
        rule_lbl = (
            f"message(presenseStrs:{matched_pres[:36]})"
            if matched_pres
            else f"{site.check_type}(http={status_code})"
        )
        return _make(
            "found",
            rule_lbl,
            (
                f"{site.site_name} verified account match ({rule_lbl}; final URL {final_url})"
                + (
                    f" [extracted: {', '.join(k for k in ('user_id', 'language', 'country', 'bio_links') if k in extracted)}]"
                    if any(k in extracted for k in ("user_id", "language", "country", "bio_links"))
                    else ""
                )
            ),
            conf=conf,
            verif=VerificationStatus.verified.value,
            url_verif="verified",
            meta=extracted,
        )

    return _make(
        "inconclusive",
        f"unexpected_http_{status_code}",
        f"{site.site_name} returned unclassified status HTTP {status_code}.",
        conf=Confidence.low.value,
        verif=VerificationStatus.candidate.value,
        url_verif="ambiguous",
    )


class MaigretEngineModule(OSINTModule):
    """Single native OpenTrace engine executing the vendored 16k+ Maigret catalog."""

    def __init__(self, catalog: MaigretDatasetCatalog | None = None) -> None:
        self._catalog = catalog

    @property
    def catalog(self) -> MaigretDatasetCatalog:
        return self._catalog or get_maigret_catalog()

    @property
    def metadata(self) -> ModuleMetadata:
        cat = self.catalog
        return ModuleMetadata(
            id=MAIGRET_ENGINE_ID,
            name="Maigret Full Site Database Engine",
            version=cat.dataset_version,
            supported_targets=[TargetType.username],
            source_name="Maigret Project Database",
            source_url="https://github.com/soxoj/maigret",
            description=(
                f"Native OpenTrace execution engine over the pinned upstream Maigret "
                f"database ({cat.total_imported} sites; {cat.direct_unique_default_count} "
                f"curated non-duplicate sites, {cat.all_unique_default_count} total unique "
                f"after Sherlock & WhatsMyName deduplication) with profile metadata extraction "
                f"(User ID, language, country, bio links)."
            ),
            category="social",
            access_type="public_web",
            timeout=240.0,
            max_requests=max(1, cat.direct_unique_default_count),
            rate_limit_per_second=28.0,
            license="MIT",
            requires_api_key=False,
            is_free=True,
            is_passive=True,
            limitations=[
                "Checks public platform endpoints ordered by traffic rank and skips sites already covered by Sherlock/WhatsMyName by default.",
                "Profile metadata extraction (user_id, language, country, bio_links) depends on public HTML/JSON structure exposed by each platform.",
                "NSFW definitions are excluded by default unless explicitly enabled.",
            ],
        )

    async def _check_single_site(
        self,
        site: MaigretCatalogSite,
        username: str,
        encoded_username: str,
        *,
        client: httpx.AsyncClient,
        host_semaphores: dict[str, asyncio.Semaphore],
        host_failures: dict[str, int],
        site_timeout: float,
    ) -> MaigretSiteCheckResult:
        t0 = time.perf_counter()
        ts = datetime.now(UTC).isoformat()

        def _err_res(
            st: str,
            rule: str,
            evidence: str,
            *,
            profile_u: str = "",
            probe_u: str = "",
        ) -> MaigretSiteCheckResult:
            return MaigretSiteCheckResult(
                source_id=site.source_id,
                site_name=site.site_name,
                category=site.category,
                category_source=site.category_source,
                category_inferred=site.category_inferred,
                nsfw=site.nsfw,
                is_engine_based=site.is_engine_based,
                overlaps_sherlock=site.overlaps_sherlock,
                overlaps_whatsmyname=site.overlaps_whatsmyname,
                status=st,
                username=username,
                canonical_url=profile_u or site.profile_url_template,
                probe_url=probe_u or site.probe_url_template or site.profile_url_template,
                http_status=None,
                validation_rule=rule,
                evidence_summary=evidence,
                confidence=Confidence.none.value,
                verification_status=VerificationStatus.unverified.value,
                url_verification_status="unverified",
                timestamp=ts,
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                site_region=site.site_country,
            )

        if site.compiled_regex and not site.compiled_regex.search(username):
            return _err_res(
                "skipped",
                f"regexCheck({site.regex_check})",
                f"Username {username!r} did not satisfy {site.site_name} pattern.",
            )

        profile_url = _sub_username(site.profile_url_template, encoded_username)
        probe_url = (
            _sub_username(site.probe_url_template, encoded_username)
            if site.probe_url_template
            else profile_url
        )

        try:
            await validate_safe_url_async(probe_url)
        except ValidationError as exc:
            return _err_res(
                "skipped",
                "ssrf_policy_guard",
                f"Blocked probe URL for {site.site_name}: {exc}",
                profile_u=profile_url,
                probe_u=probe_url,
            )

        host = (urlsplit(probe_url).hostname or site.site_name).lower()
        if host_failures[host] >= 4:
            return _err_res(
                "skipped",
                "host_circuit_breaker",
                f"Skipped {site.site_name}: host {host} exceeded circuit breaker threshold.",
                profile_u=profile_url,
                probe_u=probe_url,
            )

        req_headers = {**_DEFAULT_BROWSER_HEADERS, **site.headers}
        json_payload = (
            _sub_payload(site.request_payload, username)
            if site.request_payload is not None
            else None
        )

        async with host_semaphores[host]:
            try:
                if site.request_method == "POST":
                    if json_payload is not None:
                        response = await asyncio.wait_for(
                            client.post(probe_url, json=json_payload, headers=req_headers),
                            timeout=site_timeout,
                        )
                    else:
                        response = await asyncio.wait_for(
                            client.post(probe_url, headers=req_headers),
                            timeout=site_timeout,
                        )
                elif site.request_method == "HEAD":
                    response = await asyncio.wait_for(
                        client.head(probe_url, headers=req_headers),
                        timeout=site_timeout,
                    )
                else:
                    response = await asyncio.wait_for(
                        client.get(probe_url, headers=req_headers),
                        timeout=site_timeout,
                    )
            except (TimeoutError, httpx.TimeoutException):
                host_failures[host] += 1
                return _err_res(
                    "timeout",
                    f"timeout({site_timeout}s)",
                    f"Timed out probing {site.site_name} after {site_timeout}s.",
                    profile_u=profile_url,
                    probe_u=probe_url,
                )
            except ValidationError as exc:
                return _err_res(
                    "skipped",
                    "ssrf_redirect_guard",
                    f"Redirect blocked by SSRF guard: {exc}",
                    profile_u=profile_url,
                    probe_u=probe_url,
                )
            except httpx.ConnectError as exc:
                host_failures[host] += 1
                return _err_res(
                    "unavailable",
                    "connect_error",
                    f"Connection failed for {site.site_name}: {str(exc)[:120]}",
                    profile_u=profile_url,
                    probe_u=probe_url,
                )
            except (httpx.HTTPError, UnicodeError) as exc:
                host_failures[host] += 1
                return _err_res(
                    "error",
                    "http_transport_error",
                    f"HTTP error probing {site.site_name}: {type(exc).__name__}",
                    profile_u=profile_url,
                    probe_u=probe_url,
                )

        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        result = classify_maigret_response(
            site,
            username,
            profile_url,
            probe_url,
            response,
            elapsed_ms,
            ts,
        )
        if result.status in ("rate_limited", "blocked", "timeout", "unavailable", "error"):
            host_failures[host] += 1
        elif host_failures[host] > 0:
            host_failures[host] = 0

        _MAIGRET_SITE_HEALTH[site.source_id] = {
            "last_health_check_time": ts,
            "last_execution_status": result.status,
        }
        return result

    def _result_to_finding(
        self,
        res: MaigretSiteCheckResult,
        *,
        investigation_id: str,
        catalog: MaigretDatasetCatalog,
    ) -> dict[str, Any]:
        is_found = res.status == "found"
        meta = res.extracted_metadata
        ev_hash = compute_evidence_hash(
            res.canonical_url, res.http_status or 0, res.evidence_summary
        )
        data_payload: dict[str, Any] = {
            "platform": res.site_name,
            "username": res.username,
            "profile_url": res.canonical_url,
            "probe_url": res.probe_url,
            "http_status": res.http_status,
            "validation_rule": res.validation_rule,
            "maigret_status": res.status,
            "maigret_source_id": res.source_id,
            "category": res.category,
            "category_source": res.category_source,
            "category_inferred": res.category_inferred,
            "site_region": res.site_region,
            "page_title": res.matched_title,
            "duration_ms": res.duration_ms,
            "originating_engine": "maigret",
            "platform_definition": {
                "engine": "maigret",
                "source_id": res.source_id,
                "upstream_commit": catalog.upstream_commit_sha,
                "dataset_version": catalog.dataset_version,
                "rule": res.validation_rule,
                "license": "MIT",
            },
        }
        for key in (
            "user_id",
            "account_id",
            "language",
            "country",
            "location",
            "company",
            "job_title",
            "website",
            "email",
            "bio_links",
            "linked_socials",
            "display_name",
            "bio",
            "avatar_url",
            "followers",
            "following",
            "public_repos",
            "activity_score",
            "created_at",
            "verified",
        ):
            if meta.get(key) is not None and meta.get(key) != "":
                if key == "user_id":
                    data_payload["account_id"] = meta["user_id"]
                data_payload[key] = meta[key]
        if meta.get("bio_links") and not data_payload.get("website"):
            data_payload["website"] = meta["bio_links"][0]

        return {
            "id": f"maigret-{res.source_id}-{res.username}".lower()[:64],
            "investigation_id": investigation_id,
            "module_id": MAIGRET_ENGINE_ID,
            "module_version": catalog.dataset_version,
            "source_id": res.source_id,
            "source_name": res.site_name,
            "source_url": res.canonical_url,
            "target_type": TargetType.username.value,
            "search_type": TargetType.username.value,
            "matched_identifier": res.username,
            "display_name": meta.get("display_name"),
            "username": res.username,
            "profile_url": res.canonical_url if is_found else None,
            "public_evidence_url": res.canonical_url,
            "status": FindingStatus.found.value if is_found else FindingStatus.unknown.value,
            "source_status": (
                SourceStatus.succeeded.value if is_found else SourceStatus.unavailable.value
            ),
            "verification_status": (
                VerificationStatus.verified.value
                if is_found
                else VerificationStatus.candidate.value
            ),
            "finding_type": "verified_account" if is_found else "candidate_account",
            "url_verification_status": res.url_verification_status,
            "title": (
                f"{res.site_name}: @{res.username}"
                if is_found
                else f"{res.site_name} Candidate: @{res.username}"
            ),
            "evidence": res.evidence_summary,
            "observed_at": res.timestamp,
            "confidence": res.confidence,
            "confidence_reasons": [
                f"Maigret rule: {res.validation_rule}",
                f"Category: {res.category} ({res.category_source})",
            ],
            "limitations": [
                "Profile metadata fields are parsed strictly from public platform pages when exposed."
            ],
            "evidence_hash": ev_hash,
            "data": data_payload,
        }

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        """Execute unified Maigret sweep with overlap deduplication and metadata extraction."""
        ctx = context or {}
        inv_id = str(ctx.get("investigation_id") or "")
        cat = self.catalog

        if ctx.get("maigret_enabled") is False:
            return []

        try:
            username = normalize_sherlock_username(target)
        except ValueError as exc:
            logger.debug("Maigret skipped invalid username target %r: %s", target, exc)
            return []

        include_nsfw = bool(ctx.get("maigret_include_nsfw", False))
        dedup_overlaps = bool(ctx.get("maigret_dedup_overlaps", True))
        include_engines = bool(ctx.get("maigret_include_engines", False))
        categories = ctx.get("maigret_categories") or []
        tags = ctx.get("maigret_tags") or []
        excluded_sites = ctx.get("maigret_excluded_sites") or []
        included_sites = ctx.get("maigret_sites") or []
        resume_completed = {str(s) for s in (ctx.get("maigret_completed_sites") or [])}

        # Default scan limit keeps `standard` runs snappy (~400 top ranked non-duplicate sites)
        # while `deep` profile or explicit `maigret_max_sites=0` scans the entire eligible catalog!
        profile_mode = str(ctx.get("profile") or "standard").lower()
        default_limit = 0 if profile_mode == "deep" or included_sites else 450
        raw_max = ctx.get("maigret_max_sites")
        max_sites: int | None = (
            (int(raw_max) if int(raw_max) > 0 else None) if raw_max is not None else default_limit
        )
        max_workers = max(1, min(int(ctx.get("maigret_concurrency", 28)), 48))
        site_timeout = max(1.0, min(float(ctx.get("maigret_site_timeout", 7.0)), 30.0))

        all_without_dedup = cat.select_eligible_sites(
            include_nsfw=include_nsfw,
            exclude_overlaps=False,
            include_engines_sites=include_engines,
            categories=categories or None,
            tags=tags or None,
            excluded_sites=excluded_sites or None,
            included_sites=included_sites or None,
        )
        eligible_sites = cat.select_eligible_sites(
            include_nsfw=include_nsfw,
            exclude_overlaps=dedup_overlaps,
            include_engines_sites=include_engines,
            categories=categories or None,
            tags=tags or None,
            excluded_sites=excluded_sites or None,
            included_sites=included_sites or None,
            max_sites=max_sites,
        )
        excluded_overlaps_count = (
            sum(1 for s in all_without_dedup if s.has_overlap)
            if dedup_overlaps and not included_sites
            else 0
        )

        pending_sites = [s for s in eligible_sites if s.source_id not in resume_completed]
        resumed_count = len(eligible_sites) - len(pending_sites)
        encoded_username = quote(username, safe="._-")

        report = MaigretExecutionReport(
            engine_id=MAIGRET_ENGINE_ID,
            username=username,
            upstream_commit_sha=cat.upstream_commit_sha,
            dataset_version=cat.dataset_version,
            dataset_sha256=cat.sha256,
            total_imported=cat.total_imported,
            enabled_sites=(
                cat.all_unique_default_count if include_engines else cat.direct_unique_default_count
            ),
            eligible_for_investigation=len(eligible_sites),
            excluded_overlaps=excluded_overlaps_count,
            resumed_from_checkpoint=resumed_count,
            dedup_overlaps=dedup_overlaps,
            include_engines=include_engines,
            include_nsfw=include_nsfw,
            completed_source_ids=sorted(resume_completed),
        )

        if not pending_sites:
            ctx["_maigret_report"] = report.to_dict()
            if inv_id:
                _LAST_MAIGRET_REPORTS[inv_id] = report.to_dict()
            return []

        t_start = time.perf_counter()
        global_sem = asyncio.Semaphore(max_workers)
        host_semaphores: dict[str, asyncio.Semaphore] = defaultdict(lambda: asyncio.Semaphore(2))
        host_failures: dict[str, int] = defaultdict(int)
        on_site_callback = ctx.get("on_maigret_site_result")

        seen_positive_urls: set[str] = set()
        findings: list[dict[str, Any]] = []

        client_kwargs: dict[str, Any] = {
            "timeout": httpx.Timeout(site_timeout, connect=min(4.0, site_timeout)),
            "follow_redirects": True,
            "limits": httpx.Limits(
                max_connections=max_workers + 8,
                max_keepalive_connections=min(20, max_workers),
            ),
        }
        if ctx.get("maigret_transport") is not None:
            client_kwargs["transport"] = ctx["maigret_transport"]

        async def _worker(site: MaigretCatalogSite) -> MaigretSiteCheckResult:
            async with global_sem:
                return await self._check_single_site(
                    site,
                    username,
                    encoded_username,
                    client=client,
                    host_semaphores=host_semaphores,
                    host_failures=host_failures,
                    site_timeout=site_timeout,
                )

        async with create_safe_client(**client_kwargs) as client:
            tasks = [asyncio.create_task(_worker(site)) for site in pending_sites]
            try:
                for fut in asyncio.as_completed(tasks):
                    res = await fut
                    report.attempted += 1
                    report.completed_source_ids.append(res.source_id)

                    if res.status == "found":
                        report.found += 1
                        report.successful += 1
                        if any(
                            k in res.extracted_metadata
                            for k in ("user_id", "language", "country", "bio_links")
                        ):
                            report.profiles_with_extracted_metadata += 1
                    elif res.status == "not_found":
                        report.not_found += 1
                        report.successful += 1
                    elif res.status == "inconclusive":
                        report.inconclusive += 1
                    elif res.status == "rate_limited":
                        report.rate_limited += 1
                    elif res.status == "blocked":
                        report.blocked += 1
                    elif res.status == "timeout":
                        report.timeout += 1
                    elif res.status == "unavailable":
                        report.unavailable += 1
                    elif res.status == "error":
                        report.error += 1
                    elif res.status == "skipped":
                        report.skipped += 1

                    # Store positive/candidate/blocked/error records in site_results (and up to 600 non-matches
                    # so large sweeps keep JSON payloads lean and responsive)
                    if res.status != "not_found" or len(report.site_results) < 600:
                        report.site_results.append(res.to_summary_dict())

                    if callable(on_site_callback):
                        try:
                            on_site_callback(res.to_summary_dict())
                        except Exception:
                            pass

                    if res.status in ("found", "inconclusive"):
                        canon_key = f"{res.status}|{_canonical_url_norm(res.canonical_url)}"
                        if canon_key not in seen_positive_urls:
                            seen_positive_urls.add(canon_key)
                            findings.append(
                                self._result_to_finding(res, investigation_id=inv_id, catalog=cat)
                            )
            except asyncio.CancelledError:
                report.cancelled = True
                for t in tasks:
                    if not t.done():
                        t.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)
                report.remaining = max(0, len(pending_sites) - report.attempted)
                report.duration_ms = round((time.perf_counter() - t_start) * 1000.0, 2)
                report.site_results.sort(key=lambda item: item["site_name"].lower())
                ctx["_maigret_report"] = report.to_dict()
                ctx["_maigret_partial_findings"] = findings
                if inv_id:
                    _LAST_MAIGRET_REPORTS[inv_id] = report.to_dict()
                raise

        report.remaining = max(0, len(pending_sites) - report.attempted)
        report.duration_ms = round((time.perf_counter() - t_start) * 1000.0, 2)
        report.site_results.sort(key=lambda item: item["site_name"].lower())
        ctx["_maigret_report"] = report.to_dict()
        if inv_id:
            _LAST_MAIGRET_REPORTS[inv_id] = report.to_dict()
        return findings
