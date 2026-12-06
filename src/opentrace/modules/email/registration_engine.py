"""Native OpenTrace Email Service Registration Engine (+100 public service checks).

Clean-room asynchronous HTTP provider validating email registration availability
across 100+ SaaS, developer, productivity, media, gaming, and security platforms
without invoking external CLIs or sending password-reset spam emails.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import time
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path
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
from opentrace.modules.usernames.sherlock_engine import (
    _CAPTCHA_OR_ANTIBOT_MARKERS,
    _DEFAULT_BROWSER_HEADERS,
    _RATE_LIMIT_MARKERS,
    _decode_bounded_text,
)

logger = logging.getLogger("opentrace.modules.email.registration_engine")

EMAIL_REGISTRATION_ENGINE_ID = "email.registration_engine"
_CATALOG_PATH = Path(__file__).resolve().parents[4] / "sources" / "email_services_catalog.json"

_LAST_EMAIL_REG_REPORTS: dict[str, dict[str, Any]] = {}


def get_last_email_registration_report(investigation_id: str) -> dict[str, Any] | None:
    """Return latest recorded email registration check report for an investigation."""
    return _LAST_EMAIL_REG_REPORTS.get(investigation_id)


@dataclass(frozen=True, slots=True)
class EmailServiceRule:
    """Definition of a public email registration/account lookup check."""

    service_id: str
    name: str
    domain: str
    category: str
    method: str
    check_url: str
    payload_type: str  # "none" | "json" | "form"
    payload_template: dict[str, Any] | None
    headers: dict[str, str]
    exists_status: tuple[int, ...]
    absent_status: tuple[int, ...]
    exists_markers: tuple[str, ...]
    absent_markers: tuple[str, ...]
    rate_limit_markers: tuple[str, ...]
    check_kind: str  # "signup_availability" | "public_profile_api" | "credential_type"


@lru_cache(maxsize=1)
def load_email_services_catalog(catalog_path: Path | None = None) -> tuple[EmailServiceRule, ...]:
    """Load the pinned 100+ email registration service catalog from JSON."""
    path = catalog_path or _CATALOG_PATH
    raw = json.loads(path.read_text(encoding="utf-8"))
    services = raw.get("services") if isinstance(raw, dict) else raw
    if not isinstance(services, list):
        raise ValueError(f"Invalid email services catalog format at {path}")

    rules: list[EmailServiceRule] = []
    for item in services:
        if not isinstance(item, dict) or not item.get("name") or not item.get("check_url"):
            continue
        rules.append(
            EmailServiceRule(
                service_id=str(item.get("service_id") or f"email.svc.{item['name'].lower()}"),
                name=str(item["name"]),
                domain=str(item.get("domain") or ""),
                category=str(item.get("category") or "SaaS & Identity"),
                method=str(item.get("method") or "GET").upper(),
                check_url=str(item["check_url"]),
                payload_type=str(item.get("payload_type") or "none"),
                payload_template=(
                    item["payload_template"]
                    if isinstance(item.get("payload_template"), dict)
                    else None
                ),
                headers=(
                    {str(k): str(v) for k, v in item["headers"].items()}
                    if isinstance(item.get("headers"), dict)
                    else {}
                ),
                exists_status=tuple(int(x) for x in (item.get("exists_status") or [200])),
                absent_status=tuple(int(x) for x in (item.get("absent_status") or [404])),
                exists_markers=tuple(str(x) for x in (item.get("exists_markers") or []) if x),
                absent_markers=tuple(str(x) for x in (item.get("absent_markers") or []) if x),
                rate_limit_markers=tuple(
                    str(x) for x in (item.get("rate_limit_markers") or []) if x
                ),
                check_kind=str(item.get("check_kind") or "signup_availability"),
            )
        )
    return tuple(rules)


def _substitute_email_vars(value: Any, email: str, email_md5: str, email_sha256: str) -> Any:
    encoded = quote(email, safe="")
    if isinstance(value, str):
        return (
            value.replace("{email_encoded}", encoded)
            .replace("{email}", email)
            .replace("{md5}", email_md5)
            .replace("{sha256}", email_sha256)
        )
    if isinstance(value, dict):
        return {
            k: _substitute_email_vars(v, email, email_md5, email_sha256) for k, v in value.items()
        }
    if isinstance(value, list):
        return [_substitute_email_vars(v, email, email_md5, email_sha256) for v in value]
    return value


def classify_email_service_response(
    rule: EmailServiceRule,
    email: str,
    probe_url: str,
    response: httpx.Response,
    duration_ms: float,
    timestamp: str,
) -> dict[str, Any]:
    """Classify HTTP check strictly into registered|unregistered|rate_limited|captcha_blocked|unavailable|error."""
    status_code = int(response.status_code)
    body = _decode_bounded_text(response)
    lower_body = body.lower()
    compact_body = lower_body.replace(": ", ":")

    def _matches_marker(marker: str) -> bool:
        m = marker.lower()
        return m in lower_body or m.replace(": ", ":") in compact_body

    def _out(status_lbl: str, reason: str, conf: str = Confidence.none.value) -> dict[str, Any]:
        return {
            "service_id": rule.service_id,
            "service_name": rule.name,
            "domain": rule.domain,
            "category": rule.category,
            "check_kind": rule.check_kind,
            "status": status_lbl,
            "http_status": status_code,
            "probe_url": probe_url,
            "reason": reason,
            "confidence": conf,
            "timestamp": timestamp,
            "duration_ms": duration_ms,
        }

    # 1. Explicit rate-limit checks
    if (
        status_code == 429
        or any(_matches_marker(m) for m in rule.rate_limit_markers)
        or any(m in lower_body for m in _RATE_LIMIT_MARKERS)
    ):
        return _out("rate_limited", f"Rate limit encountered (HTTP {status_code}).")

    # 2. CAPTCHA / anti-bot / WAF challenge
    if any(m in lower_body for m in _CAPTCHA_OR_ANTIBOT_MARKERS):
        return _out("captcha_blocked", f"CAPTCHA / WAF challenge detected (HTTP {status_code}).")

    # 3. Server errors (5xx) -> unavailable
    if status_code >= 500:
        return _out("unavailable", f"Upstream server unavailable (HTTP {status_code}).")

    # 4. Access denied / 403 without explicit match markers -> captcha_blocked
    if status_code == 403 and not (
        rule.exists_markers and any(_matches_marker(m) for m in rule.exists_markers)
    ):
        return _out("captcha_blocked", "Access denied / WAF block (HTTP 403).")

    # 5. Match rule-specific absent / exists markers carefully
    if rule.absent_markers and any(_matches_marker(m) for m in rule.absent_markers):
        return _out("unregistered", f"Matched unregistered response marker (HTTP {status_code}).")

    if rule.exists_markers:
        if any(_matches_marker(m) for m in rule.exists_markers):
            return _out(
                "registered",
                f"Matched explicit registered marker on {rule.name} (HTTP {status_code}).",
                conf=Confidence.high.value,
            )
        if status_code in rule.absent_status:
            return _out("unregistered", f"Returned absent status HTTP {status_code}.")
        return _out(
            "unavailable",
            f"Ambiguous response on {rule.name} (HTTP {status_code}); required marker absent.",
        )

    # 6. Status-only rules when no body marker exists
    if status_code in rule.absent_status:
        return _out("unregistered", f"Returned absent status HTTP {status_code}.")
    if status_code in rule.exists_status and 200 <= status_code < 300:
        return _out(
            "registered",
            f"{rule.name} returned positive lookup status HTTP {status_code}.",
            conf=Confidence.medium.value,
        )

    return _out("error", f"Unexpected status HTTP {status_code}.")


@dataclass(slots=True)
class EmailRegistrationReport:
    """Honest accounting summary across all checked email registration services."""

    engine_id: str
    email: str
    total_catalog_services: int
    eligible_services: int
    attempted: int = 0
    registered: int = 0
    unregistered: int = 0
    rate_limited: int = 0
    captcha_blocked: int = 0
    unavailable: int = 0
    error: int = 0
    skipped: int = 0
    duration_ms: float = 0.0
    service_results: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class EmailRegistrationEngineModule(OSINTModule):
    """Single native OpenTrace module checking email registrations across 100+ public services."""

    def __init__(self, services: tuple[EmailServiceRule, ...] | None = None) -> None:
        self._services = services

    @property
    def services(self) -> tuple[EmailServiceRule, ...]:
        return self._services if self._services is not None else load_email_services_catalog()

    @property
    def metadata(self) -> ModuleMetadata:
        total = len(self.services)
        return ModuleMetadata(
            id=EMAIL_REGISTRATION_ENGINE_ID,
            name="Email Service Registration Engine",
            version="1.0.0",
            supported_targets=[TargetType.email],
            source_name="Native Email Registration Catalog",
            source_url="https://gravatar.com",
            description=(
                f"Checks public email account registration & availability endpoints natively "
                f"across {total} online services with strict rate-limit, CAPTCHA, and "
                f"registered/unregistered classification (no local CLI required)."
            ),
            category="email",
            access_type="public_api",
            timeout=90.0,
            max_requests=max(1, total),
            rate_limit_per_second=16.0,
            license="MIT",
            requires_api_key=False,
            is_free=True,
            is_passive=True,
            limitations=[
                "Some services enforce anti-bot WAF/CAPTCHA challenges or strict per-IP rate limits and are classified honestly as rate_limited or captcha_blocked.",
                "Never triggers destructive password-reset notifications.",
            ],
        )

    async def _probe_service(
        self,
        rule: EmailServiceRule,
        email: str,
        email_md5: str,
        email_sha256: str,
        *,
        client: httpx.AsyncClient,
        host_sems: dict[str, asyncio.Semaphore],
        site_timeout: float,
    ) -> dict[str, Any]:
        t0 = time.perf_counter()
        ts = datetime.now(UTC).isoformat()
        probe_url = str(_substitute_email_vars(rule.check_url, email, email_md5, email_sha256))

        def _err(st: str, reason: str) -> dict[str, Any]:
            return {
                "service_id": rule.service_id,
                "service_name": rule.name,
                "domain": rule.domain,
                "category": rule.category,
                "check_kind": rule.check_kind,
                "status": st,
                "http_status": None,
                "probe_url": probe_url,
                "reason": reason,
                "confidence": Confidence.none.value,
                "timestamp": ts,
                "duration_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            }

        try:
            await validate_safe_url_async(probe_url)
        except ValidationError as exc:
            return _err("skipped", f"SSRF guard blocked URL: {exc}")

        host = (urlsplit(probe_url).hostname or rule.domain or rule.name).lower()
        req_headers = {**_DEFAULT_BROWSER_HEADERS, **rule.headers}
        payload = (
            _substitute_email_vars(rule.payload_template, email, email_md5, email_sha256)
            if rule.payload_template is not None
            else None
        )

        async with host_sems[host]:
            try:
                if rule.method == "POST":
                    if rule.payload_type == "form" and isinstance(payload, dict):
                        resp = await asyncio.wait_for(
                            client.post(probe_url, data=payload, headers=req_headers),
                            timeout=site_timeout,
                        )
                    elif payload is not None:
                        resp = await asyncio.wait_for(
                            client.post(probe_url, json=payload, headers=req_headers),
                            timeout=site_timeout,
                        )
                    else:
                        resp = await asyncio.wait_for(
                            client.post(probe_url, headers=req_headers),
                            timeout=site_timeout,
                        )
                elif rule.method == "HEAD":
                    resp = await asyncio.wait_for(
                        client.head(probe_url, headers=req_headers),
                        timeout=site_timeout,
                    )
                else:
                    resp = await asyncio.wait_for(
                        client.get(probe_url, headers=req_headers),
                        timeout=site_timeout,
                    )
            except (TimeoutError, httpx.TimeoutException):
                return _err("unavailable", f"Timed out after {site_timeout}s.")
            except ValidationError as exc:
                return _err("skipped", f"Redirect blocked by SSRF guard: {exc}")
            except httpx.HTTPError as exc:
                return _err("error", f"HTTP transport error: {type(exc).__name__}")

        elapsed = round((time.perf_counter() - t0) * 1000.0, 2)
        return classify_email_service_response(rule, email, probe_url, resp, elapsed, ts)

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        ctx = context or {}
        if ctx.get("email_registration_enabled") is False:
            return []

        email = target.strip().lower()
        if "@" not in email or "." not in email.split("@", 1)[-1]:
            return []

        inv_id = str(ctx.get("investigation_id") or "")
        all_services = self.services
        cat_filter = ctx.get("email_registration_categories") or []
        norm_cats = {c.strip().lower() for c in cat_filter if isinstance(c, str) and c.strip()}
        eligible = [s for s in all_services if not norm_cats or s.category.lower() in norm_cats]

        max_workers = max(1, min(int(ctx.get("email_registration_concurrency", 14)), 32))
        site_timeout = max(1.0, min(float(ctx.get("email_registration_timeout", 6.0)), 20.0))

        md5_hex = hashlib.md5(email.encode("utf-8"), usedforsecurity=False).hexdigest()
        sha256_hex = hashlib.sha256(email.encode("utf-8")).hexdigest()

        report = EmailRegistrationReport(
            engine_id=EMAIL_REGISTRATION_ENGINE_ID,
            email=email,
            total_catalog_services=len(all_services),
            eligible_services=len(eligible),
        )

        client_kwargs: dict[str, Any] = {
            "timeout": httpx.Timeout(site_timeout, connect=min(3.5, site_timeout)),
            "follow_redirects": True,
            "limits": httpx.Limits(max_connections=max_workers + 6, max_keepalive_connections=12),
        }
        if ctx.get("email_registration_transport") is not None:
            client_kwargs["transport"] = ctx["email_registration_transport"]

        t_start = time.perf_counter()
        global_sem = asyncio.Semaphore(max_workers)
        host_sems: dict[str, asyncio.Semaphore] = defaultdict(lambda: asyncio.Semaphore(1))
        findings: list[dict[str, Any]] = []

        async def _worker(rule: EmailServiceRule) -> dict[str, Any]:
            async with global_sem:
                return await self._probe_service(
                    rule,
                    email,
                    md5_hex,
                    sha256_hex,
                    client=client,
                    host_sems=host_sems,
                    site_timeout=site_timeout,
                )

        async with create_safe_client(**client_kwargs) as client:
            tasks = [asyncio.create_task(_worker(rule)) for rule in eligible]
            for fut in asyncio.as_completed(tasks):
                res = await fut
                report.attempted += 1
                st = res["status"]
                if st == "registered":
                    report.registered += 1
                elif st == "unregistered":
                    report.unregistered += 1
                elif st == "rate_limited":
                    report.rate_limited += 1
                elif st == "captcha_blocked":
                    report.captcha_blocked += 1
                elif st == "unavailable":
                    report.unavailable += 1
                elif st == "skipped":
                    report.skipped += 1
                else:
                    report.error += 1

                report.service_results.append(res)

                if st == "registered":
                    svc_url = f"https://{res['domain']}" if res["domain"] else res["probe_url"]
                    findings.append(
                        {
                            "id": f"email-reg-{res['service_id']}-{sha256_hex[:10]}",
                            "investigation_id": inv_id,
                            "module_id": EMAIL_REGISTRATION_ENGINE_ID,
                            "module_version": "1.0.0",
                            "source_id": res["service_id"],
                            "source_name": f"{res['service_name']} (Email Check)",
                            "source_url": svc_url,
                            "target_type": TargetType.email.value,
                            "matched_identifier": email,
                            "status": FindingStatus.found.value,
                            "source_status": SourceStatus.succeeded.value,
                            "verification_status": VerificationStatus.verified.value,
                            "finding_type": "email_service_registered",
                            "title": f"{res['service_name']}: Email registered ({email})",
                            "evidence": res["reason"],
                            "observed_at": res["timestamp"],
                            "confidence": res["confidence"],
                            "evidence_hash": compute_evidence_hash(
                                res["probe_url"],
                                res["http_status"] or 0,
                                res["reason"],
                            ),
                            "data": {
                                "service_name": res["service_name"],
                                "domain": res["domain"],
                                "category": res["category"],
                                "registration_status": "registered",
                                "http_status": res["http_status"],
                                "probe_url": res["probe_url"],
                                "email": email,
                            },
                        }
                    )

        report.duration_ms = round((time.perf_counter() - t_start) * 1000.0, 2)
        report.service_results.sort(key=lambda r: (r["status"] != "registered", r["service_name"]))
        ctx["_email_registration_report"] = report.to_dict()
        if inv_id:
            _LAST_EMAIL_REG_REPORTS[inv_id] = report.to_dict()

        return findings
