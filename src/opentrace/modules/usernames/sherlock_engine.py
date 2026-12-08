"""Native OpenTrace single-engine provider powered by the pinned Sherlock dataset.

Copyright/Attribution: Site rules are loaded from the vendored MIT-licensed
Sherlock dataset (sources/sherlock_dataset.json, sources/SHERLOCK_LICENSE).
All HTTP checks reuse OpenTrace's SSRF-hardened async client, bounded
concurrency, per-domain pacing, circuit breakers, and response limits.
"""

from __future__ import annotations

import asyncio
import html
import logging
import re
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
from opentrace.modules.usernames.sherlock_catalog import (
    SherlockDatasetCatalog,
    SherlockSiteDefinition,
    get_sherlock_catalog,
)

logger = logging.getLogger("opentrace.modules.usernames.sherlock_engine")

SHERLOCK_ENGINE_ID = "username.sherlock_engine"
MAX_TEXT_INSPECT_BYTES = 512 * 1024  # Cap parsed HTML/JSON per site to prevent memory bloat

_SAFE_USERNAME_RE = re.compile(r"^[^\s/\\?#\x00-\x1f]{1,80}$")
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)

_DEFAULT_BROWSER_HEADERS: dict[str, str] = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/131.0.0.0 Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,application/json;q=0.8,*/*;q=0.7",
    "Accept-Language": "en-US,en;q=0.9",
}

_CAPTCHA_OR_ANTIBOT_MARKERS: tuple[str, ...] = (
    "cf-browser-verification",
    "cf-challenge",
    "just a moment...",
    "checking your browser before accessing",
    "verify you are human",
    "are you a human",
    "g-recaptcha",
    "hcaptcha",
    "challenges.cloudflare.com/turnstile",
    "arkoselabs",
    "datadome",
    "perimeterx",
    "px-captcha",
    "enable javascript and cookies to continue",
    "attention required! | cloudflare",
    "automated access to this page",
)

_RATE_LIMIT_MARKERS: tuple[str, ...] = (
    "too many requests",
    "rate limit exceeded",
    "rate_limit_exceeded",
    "the resource is being rate limited",
    "slow down, you are making too many requests",
)

_LOGIN_PATH_HINTS: tuple[str, ...] = (
    "/login",
    "/signin",
    "/sign-in",
    "/sign_in",
    "/accounts/login",
    "/account/login",
    "/auth/login",
    "/session/new",
    "/sso/",
)

_LOGIN_BODY_MARKERS: tuple[str, ...] = (
    "log in to continue",
    "sign in to continue",
    "you must be logged in",
    "please log in to view",
    "please sign in to view",
    "sign in to view this profile",
)

_SOFT_404_MARKERS: tuple[str, ...] = (
    "page not found",
    "user not found",
    "account not found",
    "profile not found",
    "this page doesn't exist",
    "this page does not exist",
    "sorry, this page isn't available",
    "sorry, nobody on",
    "no such user",
    "user does not exist",
    "account does not exist",
    "that user doesn't exist",
    "could not find this user",
    "we couldn't find that page",
    "404 not found",
    "404 - not found",
    "error 404",
)

# Runtime health/status cache keyed by source_id
_SITE_HEALTH_STATE: dict[str, dict[str, str | None]] = {}
_LAST_ENGINE_REPORTS: dict[str, dict[str, Any]] = {}


def get_site_health_state(source_id: str) -> dict[str, str | None]:
    """Return cached last health-check timestamp and execution status for a site."""
    return _SITE_HEALTH_STATE.get(
        source_id,
        {"last_health_check_time": None, "last_execution_status": None},
    )


def get_last_sherlock_report(investigation_id: str) -> dict[str, Any] | None:
    """Return the latest recorded Sherlock execution summary for an investigation."""
    return _LAST_ENGINE_REPORTS.get(investigation_id)


def normalize_sherlock_username(raw_username: str) -> str:
    """Safely normalize a username input without changing case sensitivity unexpectedly."""
    cleaned = raw_username.strip().lstrip("@").strip()
    if not cleaned:
        raise ValueError("Username cannot be empty.")
    if not _SAFE_USERNAME_RE.match(cleaned):
        raise ValueError("Username contains unsupported whitespace or URL control characters.")
    return cleaned


def _substitute_template(template: str, encoded_username: str) -> str:
    return template.replace("{}", encoded_username)


def _substitute_payload(payload: Any, raw_username: str) -> Any:
    if isinstance(payload, str):
        return payload.replace("{}", raw_username)
    if isinstance(payload, dict):
        return {k: _substitute_payload(v, raw_username) for k, v in payload.items()}
    if isinstance(payload, list):
        return [_substitute_payload(v, raw_username) for v in payload]
    return payload


def _canonical_url_norm(url: str) -> str:
    parsed = urlsplit(url.strip())
    scheme = parsed.scheme.lower() or "https"
    netloc = parsed.netloc.lower()
    if netloc.startswith("www."):
        netloc = netloc[4:]
    path = parsed.path.rstrip("/") or ""
    query = f"?{parsed.query}" if parsed.query else ""
    return f"{scheme}://{netloc}{path}{query}"


def _extract_title(text: str) -> str:
    match = _TITLE_RE.search(text[:32768])
    if not match:
        return ""
    return re.sub(r"\s+", " ", html.unescape(match.group(1))).strip()[:200]


def _looks_like_homepage_redirect(
    profile_url: str,
    probe_url: str,
    final_url: str,
    homepage: str,
) -> bool:
    req_path = urlsplit(probe_url).path.rstrip("/")
    final_parsed = urlsplit(final_url)
    home_parsed = urlsplit(homepage)

    if not req_path:
        return False
    final_host = final_parsed.netloc.lower().removeprefix("www.")
    home_host = home_parsed.netloc.lower().removeprefix("www.")
    if home_host and final_host != home_host:
        return False
    final_path = final_parsed.path.rstrip("/")
    home_path = home_parsed.path.rstrip("/")
    return final_path == home_path and req_path != home_path


def _looks_like_login_redirect(final_url: str) -> bool:
    parsed = urlsplit(final_url)
    lower_path = parsed.path.lower()
    if any(hint in lower_path for hint in _LOGIN_PATH_HINTS):
        return True
    query = parsed.query.lower()
    return "next=" in query and ("login" in lower_path or "auth" in lower_path)


def _decode_bounded_text(response: httpx.Response) -> str:
    content = response.content
    if len(content) > MAX_TEXT_INSPECT_BYTES:
        content = content[:MAX_TEXT_INSPECT_BYTES]
    encoding = response.encoding or "utf-8"
    return content.decode(encoding, errors="replace")


@dataclass(slots=True)
class SherlockSiteCheckResult:
    """Normalized execution result for a single Sherlock site definition."""

    source_id: str
    site_name: str
    category: str
    category_source: str
    category_inferred: bool
    nsfw: bool
    status: (
        str  # found|not_found|inconclusive|rate_limited|blocked|timeout|unavailable|error|skipped
    )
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
    matched_title: str | None = None
    url_verification_status: str = "unverified"
    snippet: str = ""
    extracted_metadata: dict[str, Any] = field(default_factory=dict)

    def to_summary_dict(self) -> dict[str, Any]:
        return {
            "source_id": self.source_id,
            "site_name": self.site_name,
            "category": self.category,
            "category_source": self.category_source,
            "category_inferred": self.category_inferred,
            "nsfw": self.nsfw,
            "status": self.status,
            "profile_url": self.canonical_url,
            "probe_url": self.probe_url,
            "http_status": self.http_status,
            "validation_rule": self.validation_rule,
            "evidence_summary": self.evidence_summary,
            "confidence": self.confidence,
            "verification_status": self.verification_status,
            "url_verification_status": self.url_verification_status,
            "timestamp": self.timestamp,
            "duration_ms": self.duration_ms,
        }


@dataclass(slots=True)
class SherlockExecutionReport:
    """Honest accounting summary for a Sherlock engine sweep."""

    engine_id: str
    username: str
    upstream_commit_sha: str
    dataset_version: str
    dataset_sha256: str
    total_imported: int
    enabled_sites: int
    eligible_for_investigation: int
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
    resumed_from_checkpoint: int = 0
    cancelled: bool = False
    duration_ms: float = 0.0
    categories_filter: list[str] = field(default_factory=list)
    include_nsfw: bool = False
    completed_source_ids: list[str] = field(default_factory=list)
    site_results: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def classify_sherlock_response(
    site: SherlockSiteDefinition,
    username: str,
    profile_url: str,
    probe_url: str,
    response: httpx.Response,
    duration_ms: float,
    timestamp: str,
) -> SherlockSiteCheckResult:
    """Classify an HTTP response strictly according to Sherlock rules and false-positive guards."""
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
    ) -> SherlockSiteCheckResult:
        return SherlockSiteCheckResult(
            source_id=site.source_id,
            site_name=site.site_name,
            category=site.category,
            category_source=site.category_source,
            category_inferred=site.category_inferred,
            nsfw=site.nsfw,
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
            snippet=body_text[:240] if body_text else "",
        )

    # 1. Explicit rate limiting detection (HTTP 429 or body rate-limit notices)
    if status_code == 429 or any(marker in lower_body for marker in _RATE_LIMIT_MARKERS):
        return _make(
            "rate_limited",
            f"rate_limit(http={status_code})",
            f"{site.site_name} rate-limited probe request (HTTP {status_code}).",
            url_verif="rate_limited",
        )

    # 2. Explicit upstream custom not-found status codes take precedence when configured
    if site.error_codes and status_code in site.error_codes:
        return _make(
            "not_found",
            f"errorCode({sorted(site.error_codes)})",
            f"{site.site_name} returned configured non-existent status code HTTP {status_code}.",
            url_verif="not_found",
        )

    # 3. Anti-bot / CAPTCHA challenge checks (even when wrapped inside HTTP 200/403/503)
    if any(marker in lower_body for marker in _CAPTCHA_OR_ANTIBOT_MARKERS):
        return _make(
            "blocked",
            "anti_bot_captcha_guard",
            f"{site.site_name} returned a CAPTCHA or WAF bot-mitigation challenge (HTTP {status_code}).",
            url_verif="captcha_blocked",
        )

    # 4. Login wall detection (HTTP 401 or redirect to login/auth path)
    if status_code == 401 or _looks_like_login_redirect(final_url):
        return _make(
            "blocked",
            f"login_wall(http={status_code})",
            f"{site.site_name} requires authentication or redirected to a login page ({final_url}).",
            url_verif="login_required",
        )

    # 5. Server errors (5xx) signify platform unavailability, not missing profile
    if status_code >= 500:
        return _make(
            "unavailable",
            f"server_unavailable(http={status_code})",
            f"{site.site_name} returned upstream server error HTTP {status_code}.",
            url_verif="unavailable",
        )

    # 6. 403 without explicit rule is access blocked rather than clean not_found
    if status_code == 403 and site.error_type != "message":
        return _make(
            "blocked",
            "http_403_access_denied",
            f"{site.site_name} denied access with HTTP 403.",
            url_verif="blocked",
        )

    # 6.5 Universal soft-404 / shutdown / redirect-drop guard on HTTP 200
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

    # 7. Standard Sherlock rule evaluation
    if site.error_type == "response_url":
        if status_code in (404, 410):
            return _make(
                "not_found",
                f"response_url(http={status_code})",
                f"{site.site_name} returned HTTP {status_code} for {probe_url}.",
                url_verif="not_found",
            )
        norm_final = _canonical_url_norm(final_url)
        norm_err = _canonical_url_norm(site.error_url or "")
        history_locs = [
            _canonical_url_norm(str(r.headers.get("location", ""))) for r in response.history
        ]
        if norm_err and (
            norm_final.startswith(norm_err)
            or any(loc.startswith(norm_err) for loc in history_locs if loc)
        ):
            return _make(
                "not_found",
                "response_url(matched_errorUrl)",
                f"{site.site_name} redirected to configured errorUrl ({final_url}).",
                url_verif="not_found",
            )

    elif site.error_type == "message":
        matched_err = next((m for m in site.error_messages if m and m in body_text), None)
        if matched_err is None:
            matched_err = next(
                (m for m in site.error_messages if m and m.lower() in lower_body),
                None,
            )
        if matched_err is not None:
            return _make(
                "not_found",
                f"message(matched:{matched_err[:60]})",
                f"{site.site_name} body matched not-found error message {matched_err[:60]!r}.",
                url_verif="not_found",
            )
        if status_code in (404, 410):
            return _make(
                "not_found",
                f"message(http={status_code})",
                f"{site.site_name} returned HTTP {status_code}.",
                url_verif="not_found",
            )

    elif site.error_type == "status_code":
        if status_code in (404, 410):
            return _make(
                "not_found",
                f"status_code(http={status_code})",
                f"{site.site_name} returned HTTP {status_code}.",
                url_verif="not_found",
            )

    # 8. On 2xx responses, enforce false-positive guards before accepting `found`
    if 200 <= status_code < 300:
        # Soft-404 guard (especially critical for status_code-based sites)
        soft_404_hit = next((m for m in _SOFT_404_MARKERS if m in lower_title), None)
        if not soft_404_hit and len(body_text) < 12000:
            soft_404_hit = next((m for m in _SOFT_404_MARKERS if m in lower_body), None)
        if soft_404_hit:
            return _make(
                "not_found",
                f"soft_404_guard({soft_404_hit})",
                f"{site.site_name} returned HTTP {status_code} with soft-404 marker {soft_404_hit!r}.",
                url_verif="not_found",
            )

        # Login wall text rendered on HTTP 200 without user handle presence
        if (
            any(marker in lower_body for marker in _LOGIN_BODY_MARKERS)
            and lower_user not in lower_title
            and lower_user not in urlsplit(final_url).path.lower()
        ):
            return _make(
                "blocked",
                "login_wall_text_guard",
                f"{site.site_name} rendered a login gate instead of a public profile.",
                url_verif="login_required",
            )

        # Generic homepage / landing redirect guard
        if _looks_like_homepage_redirect(profile_url, probe_url, final_url, site.homepage):
            return _make(
                "inconclusive",
                "generic_homepage_redirect",
                f"{site.site_name} redirected profile probe {probe_url} to generic homepage {final_url} with HTTP {status_code}.",
                conf=Confidence.low.value,
                verif=VerificationStatus.candidate.value,
                url_verif="generic_page",
            )

        # HTTP 204 No Content on an HTML profile page is ambiguous unless JSON/POST confirmed
        if status_code == 204 and site.request_method == "GET" and site.error_type == "status_code":
            return _make(
                "inconclusive",
                "http_204_ambiguous_body",
                f"{site.site_name} returned HTTP 204 with empty response body.",
                conf=Confidence.low.value,
                verif=VerificationStatus.candidate.value,
                url_verif="ambiguous",
            )

        # Verified positive match satisfying Sherlock rules + false-positive guards
        username_corroborated = bool(
            lower_user in lower_title
            or lower_user in lower_body[:20000]
            or lower_user in _canonical_url_norm(final_url)
        )
        confidence = Confidence.high.value if username_corroborated else Confidence.medium.value
        rule_desc = (
            f"{site.error_type}(http={status_code},"
            f"{'handle_in_response' if username_corroborated else 'rule_satisfied'})"
        )
        return _make(
            "found",
            rule_desc,
            (
                f"{site.site_name} satisfied Sherlock {site.error_type!r} validation "
                f"(HTTP {status_code}; final URL {final_url})."
            ),
            conf=confidence,
            verif=VerificationStatus.verified.value,
            url_verif="verified",
        )

    # 9. Any remaining non-2xx/non-404 response (e.g., 301/302 unfollowed, 400, 406, 422)
    if 400 <= status_code < 500:
        if status_code == 403:
            return _make(
                "blocked",
                f"http_{status_code}_blocked",
                f"{site.site_name} denied access with HTTP {status_code}.",
                url_verif="blocked",
            )
        return _make(
            "inconclusive",
            f"unexpected_http_{status_code}",
            f"{site.site_name} returned unexpected client status HTTP {status_code}.",
            conf=Confidence.low.value,
            verif=VerificationStatus.candidate.value,
            url_verif="ambiguous",
        )

    return _make(
        "inconclusive",
        f"unclassified_http_{status_code}",
        f"{site.site_name} returned unclassified status HTTP {status_code} ({final_url}).",
        conf=Confidence.low.value,
        verif=VerificationStatus.candidate.value,
        url_verif="ambiguous",
    )


class SherlockEngineModule(OSINTModule):
    """Single native OpenTrace engine executing the vendored Sherlock site catalog."""

    def __init__(self, catalog: SherlockDatasetCatalog | None = None) -> None:
        self._catalog = catalog

    @property
    def catalog(self) -> SherlockDatasetCatalog:
        return self._catalog or get_sherlock_catalog()

    @property
    def metadata(self) -> ModuleMetadata:
        cat = self.catalog
        return ModuleMetadata(
            id=SHERLOCK_ENGINE_ID,
            name="Sherlock Username Engine",
            version=cat.dataset_version,
            supported_targets=[TargetType.username],
            source_name="Sherlock Project Database",
            source_url="https://github.com/sherlock-project/sherlock",
            description=(
                f"Native OpenTrace execution engine over the pinned upstream Sherlock "
                f"site database ({cat.total_imported} sites; {cat.enabled_default_count} "
                f"default-enabled, {cat.nsfw_count} NSFW excluded by default)."
            ),
            category="social",
            access_type="public_web",
            timeout=180.0,
            max_requests=max(1, cat.total_imported),
            rate_limit_per_second=20.0,
            license="MIT",
            requires_api_key=False,
            is_free=True,
            is_passive=True,
            limitations=[
                "Site checks infer existence from public HTTP responses, redirects, or error text and may encounter anti-bot challenges or rate limits.",
                "Username existence across different platforms does not prove shared ownership without corroborating profile metadata.",
                "NSFW definitions are excluded by default unless explicitly enabled.",
            ],
        )

    async def _check_single_site(
        self,
        site: SherlockSiteDefinition,
        username: str,
        encoded_username: str,
        *,
        client: httpx.AsyncClient,
        host_semaphores: dict[str, asyncio.Semaphore],
        host_failures: dict[str, int],
        site_timeout: float,
    ) -> SherlockSiteCheckResult:
        t0 = time.perf_counter()
        ts = datetime.now(UTC).isoformat()

        def _err_res(
            st: str,
            rule: str,
            evidence: str,
            *,
            url_verif: str = "unverified",
            profile_u: str = "",
            probe_u: str = "",
        ) -> SherlockSiteCheckResult:
            return SherlockSiteCheckResult(
                source_id=site.source_id,
                site_name=site.site_name,
                category=site.category,
                category_source=site.category_source,
                category_inferred=site.category_inferred,
                nsfw=site.nsfw,
                status=st,
                username=username,
                canonical_url=profile_u or site.profile_url_template,
                probe_url=probe_u or site.probe_url_template or site.profile_url_template,
                http_status=None,
                validation_rule=rule,
                evidence_summary=evidence,
                confidence=Confidence.none.value,
                verification_status=VerificationStatus.unverified.value,
                url_verification_status=url_verif,
                timestamp=ts,
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            )

        # 1. Site regexCheck rule validation
        if site.compiled_regex and not site.compiled_regex.search(username):
            return _err_res(
                "skipped",
                f"regexCheck({site.regex_check})",
                f"Username {username!r} does not satisfy {site.site_name} pattern {site.regex_check!r}.",
            )

        profile_url = _substitute_template(site.profile_url_template, encoded_username)
        probe_url = (
            _substitute_template(site.probe_url_template, encoded_username)
            if site.probe_url_template
            else profile_url
        )

        # 2. Anti-SSRF validation before scheduling network I/O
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
        # Simple per-domain circuit breaker if same domain hit repeated hard failures/rate-limits
        if host_failures[host] >= 4:
            return _err_res(
                "skipped",
                "host_circuit_breaker",
                f"Skipped {site.site_name}: host {host} exceeded failure/rate-limit circuit breaker threshold.",
                profile_u=profile_url,
                probe_u=probe_url,
            )

        req_headers = {**_DEFAULT_BROWSER_HEADERS, **site.headers}
        json_payload = (
            _substitute_payload(site.request_payload, username)
            if site.request_payload is not None
            else None
        )

        host_sem = host_semaphores[host]
        async with host_sem:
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
                    f"Redirect for {site.site_name} blocked by SSRF guard: {exc}",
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
            except httpx.HTTPError as exc:
                host_failures[host] += 1
                return _err_res(
                    "error",
                    "http_transport_error",
                    f"HTTP error probing {site.site_name}: {type(exc).__name__}",
                    profile_u=profile_url,
                    probe_u=probe_url,
                )

        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        result = classify_sherlock_response(
            site,
            username,
            profile_url,
            probe_url,
            response,
            elapsed_ms,
            ts,
        )
        if result.status == "found":
            try:
                from opentrace.core.html_extractor import (
                    extract_html_metadata,
                    extract_json_profile_metadata,
                )

                ctype = str(response.headers.get("content-type", "")).lower()
                body_str = response.text or ""
                if "json" in ctype or body_str.lstrip().startswith(("{", "[")):
                    meta = extract_json_profile_metadata(
                        response.json(), fallback_url=result.canonical_url, username=username
                    )
                else:
                    meta = extract_html_metadata(body_str, base_url=result.canonical_url)
                if meta:
                    result.extracted_metadata = meta
            except Exception:
                pass
        if result.status in ("rate_limited", "blocked", "timeout", "unavailable", "error"):
            host_failures[host] += 1
        elif host_failures[host] > 0:
            host_failures[host] = 0

        _SITE_HEALTH_STATE[site.source_id] = {
            "last_health_check_time": ts,
            "last_execution_status": result.status,
        }
        return result

    def _result_to_finding(
        self,
        res: SherlockSiteCheckResult,
        *,
        investigation_id: str,
        catalog: SherlockDatasetCatalog,
    ) -> dict[str, Any]:
        is_found = res.status == "found"
        meta = res.extracted_metadata or {}
        disp = str(meta.get("display_name") or "").strip()
        bio_txt = str(meta.get("bio") or "").strip()
        loc_txt = str(meta.get("location") or "").strip()
        summary_parts: list[str] = []
        if disp and disp.lower() != res.username.lower():
            summary_parts.append(disp)
        if loc_txt:
            summary_parts.append(loc_txt)
        if isinstance(meta.get("followers"), int):
            summary_parts.append(f"{meta['followers']:,} followers")
        if isinstance(meta.get("public_repos"), int):
            summary_parts.append(f"{meta['public_repos']:,} repos")
        if bio_txt:
            summary_parts.append(bio_txt[:140])
        rich_evidence = " · ".join(summary_parts) if summary_parts else res.evidence_summary
        human_url = str(meta.get("profile_url") or res.canonical_url)
        raw_snippet = rich_evidence
        ev_hash = compute_evidence_hash(human_url, res.http_status or 0, raw_snippet)
        data_dict: dict[str, Any] = {
            "platform": res.site_name,
            "username": res.username,
            "profile_url": human_url,
            "probe_url": res.probe_url,
            "http_status": res.http_status,
            "validation_rule": res.validation_rule,
            "sherlock_status": res.status,
            "sherlock_source_id": res.source_id,
        }
        for k, v in meta.items():
            if v is not None and v != "":
                data_dict[k] = v
        return {
            "id": f"sherlock-{res.source_id}-{res.username}".lower()[:64],
            "investigation_id": investigation_id,
            "module_id": SHERLOCK_ENGINE_ID,
            "module_version": catalog.dataset_version,
            "source_id": res.source_id,
            "source_name": res.site_name,
            "source_url": human_url,
            "target_type": TargetType.username.value,
            "search_type": TargetType.username.value,
            "matched_identifier": res.username,
            "display_name": disp or None,
            "username": res.username,
            "profile_url": human_url if is_found else None,
            "public_evidence_url": human_url,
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
                f"{disp} (@{res.username}) on {res.site_name}"
                if is_found and disp and disp.lower() != res.username.lower()
                else f"{res.site_name}: @{res.username}"
                if is_found
                else f"{res.site_name} Candidate: @{res.username}"
            ),
            "evidence": rich_evidence,
            "observed_at": res.timestamp,
            "confidence": res.confidence,
            "confidence_reasons": [
                f"Sherlock rule: {res.validation_rule}",
                f"Category: {res.category} ({res.category_source})",
            ],
            "limitations": [
                "Username match reflects existence on platform; independent ownership proof requires corroborating metadata."
            ],
            "evidence_hash": ev_hash,
            "data": {
                **data_dict,
                "category": res.category,
                "category_source": res.category_source,
                "category_inferred": res.category_inferred,
                "page_title": res.matched_title,
                "duration_ms": res.duration_ms,
                "originating_engine": "sherlock",
                "platform_definition": {
                    "engine": "sherlock",
                    "source_id": res.source_id,
                    "upstream_commit": catalog.upstream_commit_sha,
                    "dataset_version": catalog.dataset_version,
                    "rule": res.validation_rule,
                    "license": "MIT",
                },
            },
        }

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        """Execute native Sherlock sweep across eligible vendored site definitions."""
        ctx = context or {}
        inv_id = str(ctx.get("investigation_id") or "")
        cat = self.catalog

        if ctx.get("sherlock_enabled") is False:
            return []

        try:
            username = normalize_sherlock_username(target)
        except ValueError as exc:
            logger.debug("Sherlock skipped invalid username target %r: %s", target, exc)
            return []

        include_nsfw = bool(ctx.get("sherlock_include_nsfw", False))
        categories = ctx.get("sherlock_categories") or []
        excluded_sites = ctx.get("sherlock_excluded_sites") or []
        included_sites = ctx.get("sherlock_sites") or []
        resume_completed = {str(s) for s in (ctx.get("sherlock_completed_sites") or [])}
        max_workers = max(1, min(int(ctx.get("sherlock_concurrency", 24)), 48))
        site_timeout = max(1.0, min(float(ctx.get("sherlock_site_timeout", 8.0)), 30.0))

        eligible_sites = cat.select_eligible_sites(
            include_nsfw=include_nsfw,
            categories=categories or None,
            excluded_sites=excluded_sites or None,
            included_sites=included_sites or None,
        )

        pending_sites = [s for s in eligible_sites if s.source_id not in resume_completed]
        resumed_count = len(eligible_sites) - len(pending_sites)
        encoded_username = quote(username, safe="._-")

        report = SherlockExecutionReport(
            engine_id=SHERLOCK_ENGINE_ID,
            username=username,
            upstream_commit_sha=cat.upstream_commit_sha,
            dataset_version=cat.dataset_version,
            dataset_sha256=cat.sha256,
            total_imported=cat.total_imported,
            enabled_sites=(cat.valid_count if include_nsfw else cat.enabled_default_count),
            eligible_for_investigation=len(eligible_sites),
            resumed_from_checkpoint=resumed_count,
            categories_filter=list(categories),
            include_nsfw=include_nsfw,
            completed_source_ids=sorted(resume_completed),
        )

        if not pending_sites:
            report.remaining = 0
            ctx["_sherlock_report"] = report.to_dict()
            if inv_id:
                _LAST_ENGINE_REPORTS[inv_id] = report.to_dict()
            return []

        t_start = time.perf_counter()
        global_sem = asyncio.Semaphore(max_workers)
        host_semaphores: dict[str, asyncio.Semaphore] = defaultdict(lambda: asyncio.Semaphore(2))
        host_failures: dict[str, int] = defaultdict(int)
        on_site_callback = ctx.get("on_sherlock_site_result")

        results: list[SherlockSiteCheckResult] = []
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
        if ctx.get("sherlock_transport") is not None:
            client_kwargs["transport"] = ctx["sherlock_transport"]

        async def _worker(site: SherlockSiteDefinition) -> SherlockSiteCheckResult:
            async with global_sem:
                res = await self._check_single_site(
                    site,
                    username,
                    encoded_username,
                    client=client,
                    host_semaphores=host_semaphores,
                    host_failures=host_failures,
                    site_timeout=site_timeout,
                )
                return res

        async with create_safe_client(**client_kwargs) as client:
            tasks = [asyncio.create_task(_worker(site)) for site in pending_sites]
            try:
                for fut in asyncio.as_completed(tasks):
                    res = await fut
                    results.append(res)
                    report.attempted += 1
                    report.completed_source_ids.append(res.source_id)

                    if res.status == "found":
                        report.found += 1
                        report.successful += 1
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

                    report.site_results.append(res.to_summary_dict())
                    if callable(on_site_callback):
                        try:
                            on_site_callback(res.to_summary_dict())
                        except Exception:
                            pass

                    # Emit verified matches and inconclusive candidates into OpenTrace findings,
                    # preventing duplicate emissions if two definitions resolve identically.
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
                ctx["_sherlock_report"] = report.to_dict()
                ctx["_sherlock_partial_findings"] = findings
                if inv_id:
                    _LAST_ENGINE_REPORTS[inv_id] = report.to_dict()
                raise

        report.remaining = max(0, len(pending_sites) - report.attempted)
        report.duration_ms = round((time.perf_counter() - t_start) * 1000.0, 2)
        report.site_results.sort(key=lambda item: item["site_name"].lower())

        ctx["_sherlock_report"] = report.to_dict()
        if inv_id:
            _LAST_ENGINE_REPORTS[inv_id] = report.to_dict()

        return findings
