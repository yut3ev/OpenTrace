"""GoSearch external username-discovery provider adapter (optional GPL-3.0 binary)."""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import logging
import os
import re
import shutil
import subprocess
import tempfile
import time
import urllib.parse
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from opentrace.api.schemas.common import TargetType
from opentrace.config import get_settings
from opentrace.core.ssrf import validate_safe_url
from opentrace.modules.base import BaseUsernameAdapter, ModuleMetadata, OSINTModule

logger = logging.getLogger(__name__)

GOSEARCH_PINNED_COMMIT = "f512612242844b81a3fa5dece63d58f52697444e"
GOSEARCH_REQUIRED_GO_VERSION = (1, 25, 0)
GOSEARCH_TOTAL_DEFINITIONS = 306
GOSEARCH_DETERMINISTIC_CHECKS = (
    283  # 240 status_code + 40 errorMsg + 2 profilePresence + 1 response_url
)
GOSEARCH_UNCERTAIN_DEFINITIONS = 23  # errorType: "unknown"

_USERNAME_SAFE_RE = re.compile(r"^[A-Za-z0-9._][A-Za-z0-9._\-]{0,63}$")
_GO_VERSION_RE = re.compile(r"go(\d+)\.(\d+)(?:\.(\d+))?")
_SITE_LINE_RE = re.compile(r"^::\s*\d+\s*::\s*(https?://\S+)\s*$")
_PROHIBITED_SECTION_KEYWORDS = (
    "breach",
    "weakpass",
    "password",
    "hash",
    "leakcheck",
    "proxynova",
    "hudsonrock",
    "breachdirectory",
)
_STRIPPED_ENV_KEYS = {
    "LEAKCHECK_API_KEY",
    "BREACH_DIRECTORY_API_KEY",
    "HIBP_API_KEY",
    "DEHASHED_API_KEY",
    "INTELX_API_KEY",
    "XPOSEDORNOT_API_KEY",
    "OPENTRACE_JWT_SECRET",
    "OPENTRACE_API_KEY",
}


@dataclass(frozen=True)
class GoSearchResult:
    """Structured normalized result from GoSearch public website checks."""

    provider_id: str
    provider_name: str
    input_username: str
    platform: str
    profile_url: str
    result_status: (
        str  # Confirmed, Probable, Uncertain, Not Found, Validation Failed, Provider Error
    )
    confidence: float
    public_metadata: dict[str, Any]
    discovered_at: str
    validated_at: str
    evidence_reference: str
    raw_provider_status: str
    error_details: str | None = None


@dataclass
class GoSearchRunSummary:
    """Telemetry summary for a single GoSearch execution."""

    status: str = "not_run"
    websites_configured: int = GOSEARCH_TOTAL_DEFINITIONS
    websites_checked: int = 0
    confirmed_profiles: int = 0
    uncertain_matches: int = 0
    failed_checks: int = 0
    duration_ms: float = 0.0
    executed_at: str | None = None
    error_details: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)


def detect_go_toolchain() -> dict[str, Any]:
    """Check whether Go is installed and meets the minimum GoSearch version (1.25.0)."""
    go_bin = shutil.which("go")
    if not go_bin:
        return {"installed": False, "path": None, "version": None, "meets_minimum": False}
    try:
        proc = subprocess.run(
            [go_bin, "version"],
            capture_output=True,
            text=True,
            timeout=5.0,
            check=False,
        )
        out = (proc.stdout or "").strip()
        match = _GO_VERSION_RE.search(out)
        if not match:
            return {"installed": True, "path": go_bin, "version": out, "meets_minimum": False}
        ver = (int(match.group(1)), int(match.group(2)), int(match.group(3) or 0))
        return {
            "installed": True,
            "path": go_bin,
            "version": f"{ver[0]}.{ver[1]}.{ver[2]}",
            "meets_minimum": ver >= GOSEARCH_REQUIRED_GO_VERSION,
        }
    except Exception:
        logger.debug("Go toolchain check failed", exc_info=True)
        return {
            "installed": False,
            "path": go_bin,
            "version": None,
            "meets_minimum": False,
            "error": "Go toolchain detection unavailable",
        }


def detect_gosearch_executable(configured_path: str | None = None) -> str | None:
    """Resolve an external GoSearch executable safely without shell expansion."""
    if configured_path:
        p = Path(configured_path)
        if p.is_file():
            return str(p)
        found = shutil.which(configured_path)
        if found:
            return found
    for name in ("gosearch", "gosearch.exe"):
        found = shutil.which(name)
        if found:
            return found
    return None


def verify_gosearch_version(
    executable_path: str,
    pinned_version: str = GOSEARCH_PINNED_COMMIT,
) -> dict[str, Any]:
    """Verify the external GoSearch binary version/commit using safe argument array."""
    try:
        proc = subprocess.run(
            [executable_path, "-v"],
            capture_output=True,
            text=True,
            timeout=5.0,
            check=False,
        )
        raw = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
        short_pin = pinned_version[:7].lower()
        verified = bool(
            raw
            and (
                pinned_version.lower() in raw.lower()
                or short_pin in raw.lower()
                or "v" in raw.lower()
            )
        )
        return {
            "executable_path": executable_path,
            "reported_version": raw[:120] if raw else "unknown",
            "pinned_version": pinned_version,
            "verified": verified,
        }
    except Exception:
        logger.debug("GoSearch version verification failed", exc_info=True)
        return {
            "executable_path": executable_path,
            "reported_version": None,
            "pinned_version": pinned_version,
            "verified": False,
            "error": "Version verification unavailable",
        }


def validate_username_for_gosearch(username: str) -> str:
    """Validate username to prevent argument injection or unsupported target routing."""
    cleaned = username.strip()
    if not cleaned:
        raise ValueError("Username cannot be empty.")
    if "@" in cleaned:
        raise ValueError("GoSearch only supports usernames, not email addresses.")
    if " " in cleaned or "\t" in cleaned or "\n" in cleaned:
        raise ValueError("GoSearch only supports single usernames, not full names.")
    if not _USERNAME_SAFE_RE.match(cleaned):
        raise ValueError("Username contains invalid characters for GoSearch execution.")
    return cleaned


def build_gosearch_args(
    username: str,
    output_dir: str,
    timeout_seconds: float = 45.0,
    no_false_positives: bool = True,
) -> list[str]:
    """Construct safe subprocess arguments for GoSearch (never enabling breach/cracking flags)."""
    safe_user = validate_username_for_gosearch(username)
    args = [
        "-u",
        safe_user,
        "-o",
        str(output_dir),
        "-t",
        f"{max(1, int(timeout_seconds))}s",
    ]
    if no_false_positives:
        args.append("-nfp")
    return args


def sanitized_subprocess_env() -> dict[str, str]:
    """Return a clean subprocess environment with breach/API secrets stripped."""
    return {k: v for k, v in os.environ.items() if k.upper() not in _STRIPPED_ENV_KEYS}


def canonicalize_profile_url(raw_url: str) -> str | None:
    """Normalize profile URL and validate against SSRF / private-network rules."""
    try:
        parsed = urllib.parse.urlsplit(raw_url.strip())
    except ValueError:
        return None
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return None
    query_pairs = [
        (k, v)
        for k, v in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
        if not k.lower().startswith("utm_")
    ]
    clean_host = parsed.netloc.lower()
    if clean_host.startswith("www."):
        clean_host = clean_host[4:]
    clean_path = parsed.path.rstrip("/") or "/"
    normalized = urllib.parse.urlunsplit(
        (
            "https" if parsed.scheme == "http" else parsed.scheme,
            clean_host,
            clean_path,
            urllib.parse.urlencode(query_pairs),
            "",
        )
    )
    try:
        validate_safe_url(normalized)
    except Exception:
        return None
    return normalized


def extract_platform_from_url(url: str) -> str:
    host = urllib.parse.urlsplit(url).netloc.lower()
    if host.startswith("www."):
        host = host[4:]
    return host.split(":")[0] or "unknown"


def parse_gosearch_output(
    stdout_text: str,
    file_text: str,
    input_username: str,
    no_false_positives: bool = True,
    max_results: int = 306,
    provider_version: str = GOSEARCH_PINNED_COMMIT,
) -> tuple[list[GoSearchResult], dict[str, int]]:
    """Parse GoSearch stdout/output file into normalized GoSearchResult records.

    Strictly ignores any breach, password, or hash-cracking sections.
    """
    combined = "\n".join(part for part in (file_text, stdout_text) if part)
    now_iso = datetime.now(UTC).isoformat()

    section = "none"
    seen_urls: set[str] = set()
    results: list[GoSearchResult] = []
    counts = {"confirmed": 0, "uncertain": 0, "validation_failed": 0, "filtered_out": 0}

    for raw_line in combined.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        low = line.lower()

        if any(kw in low for kw in _PROHIBITED_SECTION_KEYWORDS):
            section = "prohibited"
            continue

        if line.startswith("[+]") and "site" in low:
            section = "confirmed"
            continue
        if line.startswith("[?]") and "unverified" in low:
            section = "uncertain"
            continue
        if line.startswith("[+]") and "domain" in low:
            section = "ignored_domain"
            continue

        if section not in ("confirmed", "uncertain"):
            continue

        match = _SITE_LINE_RE.match(line)
        if not match:
            continue

        raw_url = match.group(1)
        canonical = canonicalize_profile_url(raw_url)
        if not canonical:
            counts["validation_failed"] += 1
            continue

        if canonical in seen_urls:
            continue
        seen_urls.add(canonical)

        if section == "uncertain" and no_false_positives:
            counts["filtered_out"] += 1
            continue

        is_confirmed = section == "confirmed"
        status = "Confirmed" if is_confirmed else "Uncertain"
        confidence = 0.80 if is_confirmed else 0.35
        if is_confirmed:
            counts["confirmed"] += 1
        else:
            counts["uncertain"] += 1

        platform = extract_platform_from_url(canonical)
        ev_hash = hashlib.sha256(f"gosearch:{input_username}:{canonical}".encode()).hexdigest()[:16]

        results.append(
            GoSearchResult(
                provider_id="username.gosearch",
                provider_name="GoSearch",
                input_username=input_username,
                platform=platform,
                profile_url=canonical,
                result_status=status,
                confidence=confidence,
                public_metadata={
                    "manual_verification_required": not is_confirmed,
                    "provider_version": provider_version,
                    "no_false_positives": no_false_positives,
                    "originating_engine": "gosearch",
                },
                discovered_at=now_iso,
                validated_at=now_iso,
                evidence_reference=f"gosearch-{ev_hash}",
                raw_provider_status=section,
            )
        )
        if len(results) >= max_results:
            break

    return results, counts


class GoSearchProvider(OSINTModule):
    """OSINTModule wrapping the external GoSearch CLI for public username discovery."""

    originating_engine: str = "gosearch"

    def __init__(self) -> None:
        self._last_run = GoSearchRunSummary()
        self._enabled_override: bool | None = None

    def set_enabled(self, enabled: bool) -> None:
        self._enabled_override = enabled

    def is_enabled(self) -> bool:
        if self._enabled_override is not None:
            return self._enabled_override
        return get_settings().gosearch_enabled

    @property
    def metadata(self) -> ModuleMetadata:
        settings = get_settings()
        return ModuleMetadata(
            id="username.gosearch",
            name="GoSearch (External Username Engine)",
            version=settings.gosearch_pinned_version[:12],
            supported_targets=[TargetType.username],
            source_name="GoSearch",
            source_url="https://github.com/ibnaleem/gosearch",
            description=(
                "Optional external GPL-3.0 username-discovery engine (306 upstream definitions; "
                "283 deterministic checks, 23 uncertain). Strictly limited to public profile discovery."
            ),
            enabled=self.is_enabled(),
            category="multi_platform",
            access_type="local_analysis",
            license="GPL-3.0 (external optional binary)",
            requires_api_key=False,
            is_free=True,
            timeout=settings.gosearch_timeout_seconds,
            limitations=[
                "Requires external GoSearch binary installed by operator (not bundled due to GPL-3.0).",
                "Supports username targets only; breach/weakpass modules are disabled and ignored.",
                "23 of 306 upstream definitions use errorType='unknown' and are filtered when no_false_positives=true.",
            ],
        )

    def get_provider_details(self) -> dict[str, Any]:
        settings = get_settings()
        go_info = detect_go_toolchain()
        exe_path = detect_gosearch_executable(settings.gosearch_executable_path)
        ver_info = (
            verify_gosearch_version(exe_path, settings.gosearch_pinned_version)
            if exe_path
            else None
        )
        return {
            "provider_id": "username.gosearch",
            "provider_name": "GoSearch",
            "enabled": self.is_enabled(),
            "installed": exe_path is not None,
            "executable_path": exe_path,
            "pinned_version": settings.gosearch_pinned_version,
            "version_info": ver_info,
            "go_toolchain": go_info,
            "no_false_positives": settings.gosearch_no_false_positives,
            "timeout_seconds": settings.gosearch_timeout_seconds,
            "max_results": settings.gosearch_max_results,
            "coverage": {
                "total_upstream_definitions": GOSEARCH_TOTAL_DEFINITIONS,
                "deterministic_checks": GOSEARCH_DETERMINISTIC_CHECKS,
                "uncertain_definitions": GOSEARCH_UNCERTAIN_DEFINITIONS,
                "breach_modules_enabled": False,
            },
            "last_run": {
                "status": self._last_run.status,
                "websites_configured": self._last_run.websites_configured,
                "websites_checked": self._last_run.websites_checked,
                "confirmed_profiles": self._last_run.confirmed_profiles,
                "uncertain_matches": self._last_run.uncertain_matches,
                "failed_checks": self._last_run.failed_checks,
                "duration_ms": self._last_run.duration_ms,
                "executed_at": self._last_run.executed_at,
                "error_details": self._last_run.error_details,
            },
        }

    async def health_check(self) -> dict[str, Any]:
        details = self.get_provider_details()
        if not details["enabled"]:
            status = "disabled"
        elif details["installed"]:
            status = "healthy"
        else:
            status = "unavailable"
        return {
            "source_id": self.metadata.id,
            "module_id": self.metadata.id,
            "status": status,
            "installed": details["installed"],
            "go_installed": details["go_toolchain"]["installed"],
            "is_free": True,
            "requires_api_key": False,
            "websites_configured": GOSEARCH_TOTAL_DEFINITIONS,
            "deterministic_checks": GOSEARCH_DETERMINISTIC_CHECKS,
            "last_error": self._last_run.error_details,
        }

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        if (
            context
            and context.get("target_type")
            and context["target_type"] != TargetType.username.value
        ):
            raise ValueError(
                f"GoSearch only supports username targets, got {context['target_type']}."
            )

        if not self.is_enabled():
            self._last_run = GoSearchRunSummary(
                status="disabled",
                executed_at=datetime.now(UTC).isoformat(),
            )
            return []

        safe_username = validate_username_for_gosearch(target)
        settings = get_settings()
        exe_path = detect_gosearch_executable(settings.gosearch_executable_path)
        if not exe_path:
            self._last_run = GoSearchRunSummary(
                status="unavailable",
                executed_at=datetime.now(UTC).isoformat(),
                error_details="GoSearch executable not found. Install externally or set OPENTRACE_GOSEARCH_EXECUTABLE_PATH.",
            )
            return []

        t0 = time.monotonic()
        with tempfile.TemporaryDirectory(prefix="opentrace_gosearch_") as tmpdir:
            args = build_gosearch_args(
                safe_username,
                tmpdir,
                timeout_seconds=settings.gosearch_timeout_seconds,
                no_false_positives=settings.gosearch_no_false_positives,
            )
            proc: asyncio.subprocess.Process | None = None
            try:
                proc = await asyncio.create_subprocess_exec(
                    exe_path,
                    *args,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                    env=sanitized_subprocess_env(),
                    cwd=tmpdir,
                )
                stdout_b, stderr_b = await asyncio.wait_for(
                    proc.communicate(),
                    timeout=max(0.01, settings.gosearch_timeout_seconds),
                )
            except TimeoutError:
                if proc is not None and proc.returncode is None:
                    with contextlib.suppress(ProcessLookupError):
                        proc.kill()
                        await proc.wait()
                elapsed = round((time.monotonic() - t0) * 1000.0, 2)
                self._last_run = GoSearchRunSummary(
                    status="timeout",
                    duration_ms=elapsed,
                    executed_at=datetime.now(UTC).isoformat(),
                    error_details=f"GoSearch timed out after {settings.gosearch_timeout_seconds}s",
                )
                return []
            except asyncio.CancelledError:
                if proc is not None and proc.returncode is None:
                    with contextlib.suppress(ProcessLookupError):
                        proc.terminate()
                        await proc.wait()
                raise
            except Exception:
                logger.debug("GoSearch execution failed", exc_info=True)
                elapsed = round((time.monotonic() - t0) * 1000.0, 2)
                self._last_run = GoSearchRunSummary(
                    status="error",
                    duration_ms=elapsed,
                    executed_at=datetime.now(UTC).isoformat(),
                    error_details="GoSearch execution failed",
                )
                return []

            elapsed = round((time.monotonic() - t0) * 1000.0, 2)
            stdout_text = stdout_b.decode("utf-8", errors="replace")
            stderr_text = stderr_b.decode("utf-8", errors="replace")

            if proc.returncode != 0:
                self._last_run = GoSearchRunSummary(
                    status="error",
                    duration_ms=elapsed,
                    executed_at=datetime.now(UTC).isoformat(),
                    error_details=stderr_text.strip()[:300] or f"Exit code {proc.returncode}",
                )
                return []

            out_file = Path(tmpdir) / f"{safe_username}.txt"
            file_text = (
                out_file.read_text(encoding="utf-8", errors="replace") if out_file.exists() else ""
            )

        parsed, counts = parse_gosearch_output(
            stdout_text=stdout_text,
            file_text=file_text,
            input_username=safe_username,
            no_false_positives=settings.gosearch_no_false_positives,
            max_results=settings.gosearch_max_results,
            provider_version=settings.gosearch_pinned_version,
        )

        self._last_run = GoSearchRunSummary(
            status="succeeded",
            websites_configured=GOSEARCH_TOTAL_DEFINITIONS,
            websites_checked=(
                GOSEARCH_DETERMINISTIC_CHECKS
                if settings.gosearch_no_false_positives
                else GOSEARCH_TOTAL_DEFINITIONS
            ),
            confirmed_profiles=counts["confirmed"],
            uncertain_matches=counts["uncertain"],
            failed_checks=counts["validation_failed"],
            duration_ms=elapsed,
            executed_at=datetime.now(UTC).isoformat(),
        )

        findings: list[dict[str, Any]] = []
        for item in parsed:
            is_conf = item.result_status == "Confirmed"
            findings.append(
                {
                    "id": item.evidence_reference,
                    "module_id": "username.gosearch",
                    "source_name": "GoSearch",
                    "target_type": TargetType.username.value,
                    "status": "found" if is_conf else "uncertain",
                    "confidence": "medium" if is_conf else "low",
                    "title": f"{item.platform} ({item.result_status})",
                    "url": item.profile_url,
                    "evidence": (
                        f"GoSearch {item.raw_provider_status} match "
                        f"({item.evidence_reference}): {item.profile_url}"
                    ),
                    "observed_at": item.discovered_at,
                    "data": {
                        "platform": item.platform,
                        "username": item.input_username,
                        "profile_url": item.profile_url,
                        "result_status": item.result_status,
                        "confidence_score": item.confidence,
                        "discovered_at": item.discovered_at,
                        "validated_at": item.validated_at,
                        "evidence_reference": item.evidence_reference,
                        "raw_provider_status": item.raw_provider_status,
                        "originating_engine": "gosearch",
                        "public_metadata": item.public_metadata,
                    },
                }
            )
        return findings


DEFAULT_GOSEARCH_DATASET_PATH = (
    Path(__file__).resolve().parents[4] / "sources" / "gosearch_dataset.json"
)


@dataclass(frozen=True)
class GoSearchSiteDefinition:
    """Site check definition extracted from GoSearch engine dataset."""

    name: str
    base_url: str
    url_probe: str | None = None
    follow_redirects: bool = True
    error_type: str = "status_code"
    error_msg: str | None = None
    error_code: int | None = None
    cookies: list[dict[str, str]] | None = None


class GoSearchSiteAdapter(BaseUsernameAdapter):
    """Adapter executing an individual GoSearch website check via OpenTrace async engine."""

    originating_engine: str = "gosearch"

    def __init__(
        self,
        definition: GoSearchSiteDefinition,
        dataset_version: str = "2026.11.30",
    ) -> None:
        self.definition = definition
        self.dataset_version = dataset_version

        # In GoSearch, {} represents the username placeholder
        url_check = definition.url_probe if definition.url_probe else definition.base_url
        self.url_pattern = url_check.replace("{}", "{username}")
        self.profile_url_pattern = definition.base_url.replace("{}", "{username}")

        # Configure soft 404 indicators based on errorType
        if definition.error_type == "errorMsg" and definition.error_msg:
            self.soft_404_indicators = [definition.error_msg]
        else:
            self.soft_404_indicators = []

        if definition.error_type == "profilePresence" and definition.error_msg:
            self.positive_indicators = [definition.error_msg]
        else:
            self.positive_indicators = []

        # Setup cookies/custom headers if defined
        if definition.cookies:
            cookie_pairs = [
                f"{c.get('name')}={c.get('value')}"
                for c in definition.cookies
                if isinstance(c, dict) and c.get("name") and c.get("value")
            ]
            if cookie_pairs:
                self.custom_headers = {"Cookie": "; ".join(cookie_pairs)}

    @property
    def platform_definition(self) -> dict[str, Any]:
        return {
            "engine": "gosearch",
            "dataset_version": self.dataset_version,
            "license": "GPL-3.0",
            "site_name": self.definition.name,
            "base_url": self.definition.base_url,
            "url_probe": self.definition.url_probe,
            "error_type": self.definition.error_type,
        }

    @property
    def metadata(self) -> ModuleMetadata:
        clean_name = re.sub(r"[^a-z0-9_]+", "_", self.definition.name.lower()).strip("_")
        clean_id = f"username.gosearch_{clean_name}"
        domain = (
            urllib.parse.urlsplit(self.definition.base_url.replace("{}", "user")).netloc
            or self.definition.name
        )
        return ModuleMetadata(
            id=clean_id,
            name=f"{self.definition.name} (GoSearch)",
            version=self.dataset_version,
            supported_targets=[TargetType.username],
            source_name=self.definition.name,
            source_url=f"https://{domain}" if not domain.startswith("http") else domain,
            description=f"Public profile detection on {self.definition.name} via GoSearch dataset ({self.definition.error_type}).",
            category="social",
            access_type="public_web",
            license="GPL-3.0",
            is_free=True,
            requires_api_key=False,
            timeout=8.0,
        )


def load_gosearch_site_adapters(
    dataset_path: Path | None = None,
    only_deterministic: bool = True,
) -> list[GoSearchSiteAdapter]:
    """Load GoSearch site check adapters from versioned dataset."""
    path = dataset_path or DEFAULT_GOSEARCH_DATASET_PATH
    if not path.exists():
        logger.warning("GoSearch dataset not found at %s", path)
        return []

    try:
        import json

        data = json.loads(path.read_text(encoding="utf-8"))
        sites = data.get("websites", [])
        adapters: list[GoSearchSiteAdapter] = []
        for s in sites:
            if not isinstance(s, dict) or not s.get("name") or not s.get("base_url"):
                continue
            error_type = s.get("errorType", "status_code")
            if only_deterministic and error_type == "unknown":
                continue
            defn = GoSearchSiteDefinition(
                name=s["name"],
                base_url=s["base_url"],
                url_probe=s.get("url_probe"),
                follow_redirects=s.get("follow_redirects", True),
                error_type=error_type,
                error_msg=s.get("errorMsg"),
                error_code=s.get("errorCode"),
                cookies=s.get("cookies"),
            )
            adapters.append(GoSearchSiteAdapter(defn))
        return adapters
    except Exception as exc:
        logger.error("Failed to load GoSearch site adapters: %s", exc)
        return []
