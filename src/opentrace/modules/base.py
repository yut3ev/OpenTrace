"""Base definitions and interfaces for OSINT modules and source adapters."""

from __future__ import annotations

import abc
from dataclasses import dataclass, field
from typing import Any

from opentrace.api.schemas.common import TargetType


@dataclass
class ModuleMetadata:
    """Metadata describing an OSINT module's identity, capabilities, and operational limits."""

    id: str
    name: str
    version: str
    supported_targets: list[TargetType]
    source_name: str
    source_url: str
    description: str
    enabled: bool = True
    implementation_status: str = "implemented"  # implemented, tested, requires_api_key, requires_oauth, public_web, temporarily_unavailable, planned
    category: str = "general"  # developer, social, blogging, creative, gaming, messaging, email, phone, people, web
    access_type: str = "public_web"  # public_web, public_api, requires_api_key, local_analysis
    limitations: list[str] = field(default_factory=list)
    timeout: float = 10.0
    max_requests: int = 5
    rate_limit_per_second: float = 1.0
    license: str = "MIT"
    requires_api_key: bool = False
    is_free: bool = True
    rate_limit_policy: str = "default"
    privacy_classification: str = "public"
    is_passive: bool = True
    aliases: list[str] = field(default_factory=list)
    last_verified_at: str | None = None


class OSINTModule(abc.ABC):
    """Abstract base class for all OSINT collection modules and source adapters."""

    @property
    @abc.abstractmethod
    def metadata(self) -> ModuleMetadata:
        """Module metadata declaration."""
        ...

    @abc.abstractmethod
    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        """Execute the module against a normalized target identifier.

        Returns a list of raw finding dictionaries conforming to FindingSchema.
        """
        ...

    @property
    def source_id(self) -> str:
        return self.metadata.id

    @property
    def source_name(self) -> str:
        return self.metadata.source_name

    @property
    def category(self) -> str:
        return self.metadata.category

    @property
    def base_url(self) -> str:
        return self.metadata.source_url

    @property
    def license(self) -> str:
        return self.metadata.license

    @property
    def requires_api_key(self) -> bool:
        return self.metadata.requires_api_key

    @property
    def is_free(self) -> bool:
        return self.metadata.is_free

    @property
    def timeout(self) -> float:
        return self.metadata.timeout

    @property
    def rate_limit_policy(self) -> str:
        return self.metadata.rate_limit_policy

    async def check_availability(self) -> bool:
        """Check if source is reachable and operational."""
        return self.metadata.enabled

    def is_configured(self) -> bool:
        """Return True if all required credentials/configuration for this module are present."""
        return not self.requires_api_key

    def effective_status(self) -> str:
        """Return honest runtime status distinguishing implemented vs requires_api_key."""
        if self.requires_api_key and not self.is_configured():
            return "requires_api_key"
        return self.metadata.implementation_status

    async def health_check(self) -> dict[str, Any]:
        """Perform a basic health check on the source adapter."""
        return {
            "source_id": self.source_id,
            "status": "healthy" if self.metadata.enabled else "disabled",
            "effective_status": self.effective_status(),
            "is_free": self.is_free,
            "requires_api_key": self.requires_api_key,
            "is_configured": self.is_configured(),
        }

    async def search(
        self, query: str, context: dict[str, Any] | None = None
    ) -> list[dict[str, Any]]:
        """Unified search interface delegating to run()."""
        return await self.run(query, context)

    def normalize_result(self, raw_result: dict[str, Any]) -> dict[str, Any]:
        """Normalize raw finding dictionary according to common schema."""
        return raw_result

    def supports(self, target_type: TargetType | str) -> bool:
        """Check if target type is supported by this module."""
        val = target_type.value if isinstance(target_type, TargetType) else target_type
        return any(t.value == val for t in self.metadata.supported_targets)


class BaseUsernameAdapter(OSINTModule):
    """High-reliability base adapter for public username profile discovery.

    Handles URL templating, soft-404 detection, JSON/HTML validation, rate-limiting,
    honest status taxonomy, and cryptographic evidence hashing.
    """

    url_pattern: str = ""
    profile_url_pattern: str = ""
    soft_404_indicators: list[str] = []
    positive_indicators: list[str] = []
    json_required_keys: list[str] = []
    custom_headers: dict[str, str] = {}
    is_json_api: bool = False
    originating_engine: str = ""

    def get_originating_engine(self) -> str:
        """Return the engine that defined this site rule (sherlock, whatsmyname, maigret, or opentrace_native)."""
        if self.originating_engine:
            return self.originating_engine
        mod_path = self.__class__.__module__
        if "sherlock_" in mod_path:
            return "sherlock"
        if "whatsmyname" in mod_path:
            return "whatsmyname"
        if "maigret" in mod_path:
            return "maigret"
        return "opentrace_native"

    @property
    def platform_definition(self) -> dict[str, Any]:
        """Return platform definition provenance metadata."""
        return {
            "engine": self.get_originating_engine(),
            "url_pattern": self.url_pattern,
            "profile_url_pattern": self.profile_url_pattern or self.url_pattern,
            "license": self.metadata.license,
        }

    def get_url(self, username: str) -> str:
        pattern = self.url_pattern
        if "{account}" in pattern:
            pattern = pattern.replace("{account}", "{username}")
        if "{user}" in pattern:
            pattern = pattern.replace("{user}", "{username}")
        try:
            return pattern.format(username=username)
        except Exception:
            return pattern.replace("{username}", username)

    def get_profile_url(self, username: str) -> str:
        pattern = self.profile_url_pattern or self.url_pattern
        if "{account}" in pattern:
            pattern = pattern.replace("{account}", "{username}")
        if "{user}" in pattern:
            pattern = pattern.replace("{user}", "{username}")
        try:
            return pattern.format(username=username)
        except Exception:
            return pattern.replace("{username}", username)

    def extract_profile_data(
        self,
        response: Any,
        username: str,  # response is httpx.Response
    ) -> dict[str, Any]:
        """Extract structured fields like display_name, avatar_url, bio, stats, and links from JSON or HTML."""
        fallback_url = self.get_profile_url(username)
        content_type = ""
        try:
            content_type = str(response.headers.get("content-type", "")).lower()
        except Exception:
            content_type = ""
        body_snip = ""
        try:
            body_snip = (response.text or "").lstrip()[:2]
        except Exception:
            body_snip = ""

        looks_json = (
            self.is_json_api
            or "application/json" in content_type
            or "+json" in content_type
            or body_snip.startswith(("{", "["))
        )

        if looks_json:
            try:
                from opentrace.core.html_extractor import extract_json_profile_metadata

                payload = response.json()
                extracted = extract_json_profile_metadata(
                    payload, fallback_url=fallback_url, username=username
                )
                extracted.setdefault("site_name", self.metadata.source_name)
                return extracted
            except Exception:
                pass

        try:
            from opentrace.core.html_extractor import extract_html_metadata

            meta = extract_html_metadata(response.text, base_url=fallback_url)
            out: dict[str, Any] = {
                "username": username,
                "profile_url": meta.get("profile_url") or fallback_url,
                "display_name": meta.get("display_name") or username,
                "bio": meta.get("bio"),
                "avatar_url": meta.get("avatar_url"),
                "site_name": meta.get("site_name") or self.metadata.source_name,
            }
            for extra_key in (
                "location",
                "company",
                "job_title",
                "linked_socials",
                "followers",
                "following",
                "posts",
                "public_repos",
                "activity_score",
                "created_at",
            ):
                if meta.get(extra_key) is not None and meta.get(extra_key) != "":
                    out[extra_key] = meta[extra_key]
            return out
        except Exception:
            pass
        return {
            "username": username,
            "profile_url": fallback_url,
        }

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        import uuid
        from datetime import UTC, datetime

        import httpx

        from opentrace.api.schemas.common import (
            Confidence,
            FindingStatus,
            SourceStatus,
            VerificationStatus,
        )
        from opentrace.config import get_settings
        from opentrace.core.errors import ValidationError
        from opentrace.core.evidence import compute_evidence_hash
        from opentrace.core.ssrf import create_safe_client, validate_safe_url_async

        settings = get_settings()
        inv_id = (context or {}).get("investigation_id", "")
        observed_at = datetime.now(UTC)
        fid = str(uuid.uuid4())
        url = self.get_url(target)
        profile_url = self.get_profile_url(target)

        base: dict[str, Any] = {
            "id": fid,
            "investigation_id": inv_id,
            "module_id": self.metadata.id,
            "source_id": self.metadata.id,
            "source_name": self.metadata.source_name,
            "target_type": TargetType.username.value,
            "search_type": TargetType.username.value,
            "matched_identifier": target,
            "observed_at": observed_at,
            "source_url": profile_url,
            "limitations": self.metadata.limitations,
        }

        headers = {
            "User-Agent": settings.user_agent,
            "Accept": "application/json"
            if self.is_json_api
            else "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
            **self.custom_headers,
        }

        timeout = httpx.Timeout(self.metadata.timeout, connect=4.0)

        try:
            # Validate target URL upfront against SSRF (non-blocking)
            await validate_safe_url_async(url)
            async with create_safe_client(
                timeout=timeout, follow_redirects=True, headers=headers
            ) as client:
                res = await client.get(url)

            status_code = res.status_code
            body_text = res.text
            final_url = str(res.url)

            # Check for bot challenge or CAPTCHA across any response code
            from opentrace.core.html_extractor import (
                detect_universal_soft_404,
                is_captcha_or_bot_challenge,
                is_generic_landing_or_login,
            )

            is_captcha, captcha_reason = is_captcha_or_bot_challenge(body_text, status_code)
            if is_captcha:
                return [
                    {
                        **base,
                        "status": FindingStatus.unknown.value,
                        "source_status": SourceStatus.blocked.value,
                        "verification_status": VerificationStatus.unverified.value,
                        "finding_type": "blocked",
                        "url_verification_status": "captcha_blocked",
                        "title": f"CAPTCHA or bot-protection challenge on {self.metadata.source_name}",
                        "evidence": f"Automated bot challenge detected: {captcha_reason}.",
                        "confidence": Confidence.none.value,
                        "confidence_reasons": [
                            "Remote host presented CAPTCHA or anti-scraping challenge"
                        ],
                        "data": {
                            "status_code": status_code,
                            "blocked": True,
                            "challenge": captcha_reason,
                        },
                        "evidence_hash": compute_evidence_hash(url, status_code, "captcha"),
                    }
                ]

            # 1. Successful HTTP 200 response
            if status_code == 200:
                # Check for generic landing / login redirect
                is_generic, generic_reason = is_generic_landing_or_login(
                    body_text, final_url, target
                )
                if is_generic:
                    return [
                        {
                            **base,
                            "status": FindingStatus.not_found.value,
                            "source_status": SourceStatus.no_match.value,
                            "verification_status": VerificationStatus.unverified.value,
                            "finding_type": "generic_reference",
                            "url_verification_status": "generic_page",
                            "title": f"Generic platform or login page on {self.metadata.source_name}",
                            "evidence": f"Response redirected to generic page or login: {generic_reason}.",
                            "confidence": Confidence.high.value,
                            "confidence_reasons": [
                                "Page URL or content represents generic platform directory"
                            ],
                            "data": {
                                "status_code": 200,
                                "generic_page": True,
                                "reason": generic_reason,
                            },
                            "evidence_hash": compute_evidence_hash(url, 200, "generic"),
                        }
                    ]

                # Check for soft-404 text indicators (site-specific + universal soft-404 / shutdown / missing-username guard)
                lower_body = body_text.lower()
                for indicator in self.soft_404_indicators:
                    if indicator.lower() in lower_body:
                        return [
                            {
                                **base,
                                "status": FindingStatus.not_found.value,
                                "source_status": SourceStatus.no_match.value,
                                "verification_status": VerificationStatus.unverified.value,
                                "finding_type": "not_found",
                                "url_verification_status": "not_found",
                                "title": f"No public profile for '{target}' on {self.metadata.source_name}",
                                "evidence": f"Soft-404 detected: page contains '{indicator}'.",
                                "confidence": Confidence.high.value,
                                "confidence_reasons": [
                                    "Soft-404 text pattern matched on source response"
                                ],
                                "data": {"status_code": 200, "soft_404": True},
                                "evidence_hash": compute_evidence_hash(url, 200, indicator),
                            }
                        ]

                # Redirect username-drop guard: if requested URL had target but final URL dropped it completely
                if (
                    target.lower() in url.lower()
                    and target.lower() not in final_url.lower()
                    and not self.is_json_api
                ):
                    return [
                        {
                            **base,
                            "status": FindingStatus.not_found.value,
                            "source_status": SourceStatus.no_match.value,
                            "verification_status": VerificationStatus.unverified.value,
                            "finding_type": "not_found",
                            "url_verification_status": "not_found",
                            "title": f"No public profile for '{target}' on {self.metadata.source_name}",
                            "evidence": f"Redirected away from username URL to '{final_url}'.",
                            "confidence": Confidence.high.value,
                            "confidence_reasons": [
                                "Final redirected URL no longer references target username"
                            ],
                            "data": {"status_code": 200, "redirected_url": final_url},
                            "evidence_hash": compute_evidence_hash(url, 200, "redirect_drop"),
                        }
                    ]

                # Universal soft-404, dead-site shutdown, and username-presence verification
                is_univ_404, univ_reason = detect_universal_soft_404(body_text, target)
                if is_univ_404:
                    return [
                        {
                            **base,
                            "status": FindingStatus.not_found.value,
                            "source_status": SourceStatus.no_match.value,
                            "verification_status": VerificationStatus.unverified.value,
                            "finding_type": "not_found",
                            "url_verification_status": "not_found",
                            "title": f"No public profile for '{target}' on {self.metadata.source_name}",
                            "evidence": univ_reason,
                            "confidence": Confidence.high.value,
                            "confidence_reasons": [univ_reason],
                            "data": {"status_code": 200, "soft_404": True, "reason": univ_reason},
                            "evidence_hash": compute_evidence_hash(url, 200, "universal_soft_404"),
                        }
                    ]

                # Check for positive match indicators if specified
                if self.positive_indicators:
                    matched_positive = any(
                        pos.lower() in lower_body for pos in self.positive_indicators
                    )
                    if not matched_positive:
                        return [
                            {
                                **base,
                                "status": FindingStatus.not_found.value,
                                "source_status": SourceStatus.no_match.value,
                                "verification_status": VerificationStatus.unverified.value,
                                "finding_type": "not_found",
                                "url_verification_status": "not_found",
                                "title": f"No public profile for '{target}' on {self.metadata.source_name}",
                                "evidence": "Positive match indicator pattern not found in response.",
                                "confidence": Confidence.high.value,
                                "confidence_reasons": [
                                    "Response did not contain expected profile match indicators"
                                ],
                                "data": {"status_code": 200, "positive_indicator_unmatched": True},
                                "evidence_hash": compute_evidence_hash(
                                    url, 200, "positive_unmatched"
                                ),
                            }
                        ]

                # Check JSON required keys if applicable
                if self.is_json_api:
                    try:
                        json_data = res.json()
                        if isinstance(json_data, dict):
                            for req_key in self.json_required_keys:
                                if req_key not in json_data:
                                    return [
                                        {
                                            **base,
                                            "status": FindingStatus.not_found.value,
                                            "source_status": SourceStatus.no_match.value,
                                            "verification_status": VerificationStatus.unverified.value,
                                            "finding_type": "not_found",
                                            "url_verification_status": "not_found",
                                            "title": f"No public profile for '{target}' on {self.metadata.source_name}",
                                            "evidence": f"JSON payload missing expected key '{req_key}'.",
                                            "confidence": Confidence.medium.value,
                                            "confidence_reasons": [
                                                "API response missing required user identity fields"
                                            ],
                                            "data": {"status_code": 200},
                                            "evidence_hash": compute_evidence_hash(
                                                url, 200, "missing_key"
                                            ),
                                        }
                                    ]
                    except Exception:
                        return [
                            {
                                **base,
                                "status": FindingStatus.unknown.value,
                                "source_status": SourceStatus.unavailable.value,
                                "verification_status": VerificationStatus.unverified.value,
                                "finding_type": "error",
                                "url_verification_status": "verification_error",
                                "title": f"Invalid JSON response from {self.metadata.source_name}",
                                "evidence": "Failed to parse API response as JSON.",
                                "confidence": Confidence.none.value,
                                "confidence_reasons": ["JSON parse error from remote endpoint"],
                                "data": {"status_code": 200},
                                "evidence_hash": compute_evidence_hash(url, 200, "json_error"),
                            }
                        ]

                # Confirmed valid profile
                extracted = self.extract_profile_data(res, target)
                candidate_profile_url = extracted.get("profile_url") or profile_url
                is_gen_url, _ = is_generic_landing_or_login("", candidate_profile_url, target)
                if is_gen_url:
                    return [
                        {
                            **base,
                            "status": FindingStatus.not_found.value,
                            "source_status": SourceStatus.no_match.value,
                            "verification_status": VerificationStatus.unverified.value,
                            "finding_type": "generic_reference",
                            "url_verification_status": "generic_page",
                            "title": f"Generic directory URL rejected on {self.metadata.source_name}",
                            "evidence": f"Extracted profile URL '{candidate_profile_url}' is a generic platform directory.",
                            "confidence": Confidence.high.value,
                            "confidence_reasons": [
                                "Profile URL resolved to generic platform directory"
                            ],
                            "data": {"status_code": 200, "rejected_url": candidate_profile_url},
                            "evidence_hash": compute_evidence_hash(
                                url, 200, "rejected_generic_url"
                            ),
                        }
                    ]

                extracted.setdefault("originating_engine", self.get_originating_engine())
                extracted.setdefault("platform_definition", self.platform_definition)
                disp = str(extracted.get("display_name") or "").strip()
                bio_txt = str(extracted.get("bio") or "").strip()
                loc_txt = str(extracted.get("location") or "").strip()
                comp_txt = str(extracted.get("company") or "").strip()
                summary_parts: list[str] = []
                if disp and disp.lower() != target.lower():
                    summary_parts.append(disp)
                if loc_txt:
                    summary_parts.append(loc_txt)
                if comp_txt:
                    summary_parts.append(comp_txt)
                if isinstance(extracted.get("followers"), int):
                    summary_parts.append(f"{extracted['followers']:,} followers")
                if isinstance(extracted.get("public_repos"), int):
                    summary_parts.append(f"{extracted['public_repos']:,} repos")
                if bio_txt:
                    summary_parts.append(bio_txt[:140])
                rich_evidence = (
                    " · ".join(summary_parts)
                    if summary_parts
                    else f"Confirmed public profile at {candidate_profile_url} (HTTP 200)."
                )
                rich_title = (
                    f"{disp} (@{target}) on {self.metadata.source_name}"
                    if disp and disp.lower() != target.lower()
                    else f"Public profile found for '{target}' on {self.metadata.source_name}"
                )
                return [
                    {
                        **base,
                        "profile_url": candidate_profile_url,
                        "source_url": candidate_profile_url,
                        "status": FindingStatus.found.value,
                        "source_status": SourceStatus.succeeded.value,
                        "verification_status": VerificationStatus.verified.value,
                        "finding_type": "verified_account",
                        "url_verification_status": "verified_profile",
                        "title": rich_title,
                        "evidence": rich_evidence,
                        "confidence": Confidence.high.value,
                        "confidence_reasons": [
                            f"Verified public profile on {self.metadata.source_name} with confirmed profile evidence"
                        ],
                        "data": extracted,
                        "evidence_hash": compute_evidence_hash(
                            url, 200, body_text[:200] if body_text else target
                        ),
                    }
                ]

            # 2. Definite 404 Not Found or 410 Gone (Permanently removed)
            elif status_code in (404, 410):
                status_desc = "HTTP 404 Not Found" if status_code == 404 else "HTTP 410 Gone"
                return [
                    {
                        **base,
                        "status": FindingStatus.not_found.value,
                        "source_status": SourceStatus.no_match.value,
                        "verification_status": VerificationStatus.unverified.value,
                        "finding_type": "not_found",
                        "url_verification_status": "not_found",
                        "title": f"No profile found for '{target}' on {self.metadata.source_name}",
                        "evidence": f"{self.metadata.source_name} returned {status_desc}.",
                        "confidence": Confidence.high.value,
                        "confidence_reasons": [
                            f"{status_desc} verified non-existence of public profile"
                        ],
                        "data": {"status_code": status_code},
                        "evidence_hash": compute_evidence_hash(url, status_code, None),
                    }
                ]

            # 3. Rate Limited
            elif status_code == 429:
                return [
                    {
                        **base,
                        "status": FindingStatus.unknown.value,
                        "source_status": SourceStatus.rate_limited.value,
                        "verification_status": VerificationStatus.unverified.value,
                        "finding_type": "rate_limited",
                        "url_verification_status": "unavailable",
                        "title": f"Rate limit reached on {self.metadata.source_name}",
                        "evidence": f"HTTP 429 Too Many Requests from {self.metadata.source_name}.",
                        "confidence": Confidence.none.value,
                        "confidence_reasons": ["Source throttled request due to rate limits"],
                        "data": {"status_code": 429},
                        "evidence_hash": compute_evidence_hash(url, 429, None),
                    }
                ]

            # 4. Access Blocked / WAF / Cloudflare
            elif status_code in (401, 403):
                return [
                    {
                        **base,
                        "status": FindingStatus.unknown.value,
                        "source_status": SourceStatus.blocked.value,
                        "verification_status": VerificationStatus.unverified.value,
                        "finding_type": "blocked",
                        "url_verification_status": "unavailable",
                        "title": f"Access blocked by {self.metadata.source_name}",
                        "evidence": f"HTTP {status_code} Access Denied / WAF challenge.",
                        "confidence": Confidence.none.value,
                        "confidence_reasons": ["Remote host rejected unauthenticated request"],
                        "data": {"status_code": status_code},
                        "evidence_hash": compute_evidence_hash(url, status_code, None),
                    }
                ]

            # 5. Server Error
            elif status_code >= 500:
                return [
                    {
                        **base,
                        "status": FindingStatus.unknown.value,
                        "source_status": SourceStatus.unavailable.value,
                        "verification_status": VerificationStatus.unverified.value,
                        "finding_type": "unavailable",
                        "url_verification_status": "unavailable",
                        "title": f"Service unavailable for {self.metadata.source_name}",
                        "evidence": f"Remote server returned HTTP {status_code} server error.",
                        "confidence": Confidence.none.value,
                        "confidence_reasons": ["Remote service outage or internal server error"],
                        "data": {"status_code": status_code},
                        "evidence_hash": compute_evidence_hash(url, status_code, None),
                    }
                ]

            # Other status codes
            else:
                return [
                    {
                        **base,
                        "status": FindingStatus.unknown.value,
                        "source_status": SourceStatus.unavailable.value,
                        "verification_status": VerificationStatus.unverified.value,
                        "title": f"Unexpected response from {self.metadata.source_name}",
                        "evidence": f"Remote host returned unexpected HTTP status {status_code}.",
                        "confidence": Confidence.none.value,
                        "confidence_reasons": ["Non-standard HTTP status code"],
                        "data": {"status_code": status_code},
                        "evidence_hash": compute_evidence_hash(url, status_code, None),
                    }
                ]

        except ValidationError as exc:
            return [
                {
                    **base,
                    "status": FindingStatus.unknown.value,
                    "source_status": SourceStatus.blocked.value,
                    "verification_status": VerificationStatus.unverified.value,
                    "title": f"SSRF Blocked for {self.metadata.source_name}",
                    "evidence": f"Request blocked by SSRF egress guard: {exc}",
                    "confidence": Confidence.none.value,
                    "confidence_reasons": [
                        "Target resolved to prohibited host, link-local, or private IP"
                    ],
                    "data": {"reason": str(exc), "ssrf_blocked": True},
                    "evidence_hash": compute_evidence_hash(url, None, "ssrf_blocked"),
                }
            ]
        except TimeoutError:
            return [
                {
                    **base,
                    "status": FindingStatus.unknown.value,
                    "source_status": SourceStatus.unavailable.value,
                    "verification_status": VerificationStatus.unverified.value,
                    "title": f"Timeout connecting to {self.metadata.source_name}",
                    "evidence": f"Request exceeded timeout limit of {self.metadata.timeout}s.",
                    "confidence": Confidence.none.value,
                    "confidence_reasons": ["Network timeout"],
                    "data": {"timeout": True},
                    "evidence_hash": compute_evidence_hash(url, None, "timeout"),
                }
            ]
        except (httpx.HTTPError, OSError) as exc:
            return [
                {
                    **base,
                    "status": FindingStatus.unknown.value,
                    "source_status": SourceStatus.unavailable.value,
                    "verification_status": VerificationStatus.unverified.value,
                    "title": f"{self.metadata.source_name} temporarily unreachable",
                    "evidence": f"Upstream network error: {type(exc).__name__}: {str(exc) or 'connection failed'}",
                    "confidence": Confidence.none.value,
                    "confidence_reasons": ["Upstream host unreachable"],
                    "data": {"reason": f"{type(exc).__name__}: {str(exc) or 'connection failed'}"},
                    "evidence_hash": compute_evidence_hash(url, None, "unavailable"),
                }
            ]
        except Exception as exc:
            return [
                {
                    **base,
                    "status": FindingStatus.error.value,
                    "source_status": SourceStatus.error.value,
                    "verification_status": VerificationStatus.unverified.value,
                    "title": f"Connection error for {self.metadata.source_name}",
                    "evidence": f"Request failed: {type(exc).__name__}: {str(exc)}",
                    "confidence": Confidence.none.value,
                    "confidence_reasons": ["Network transport error"],
                    "data": {"error": str(exc)},
                    "evidence_hash": compute_evidence_hash(url, None, "error"),
                }
            ]
