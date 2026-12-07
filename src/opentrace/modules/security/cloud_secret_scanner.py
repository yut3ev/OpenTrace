"""Cloud Storage Buckets & Public Code Secret Exposure Scanner Module."""

from __future__ import annotations

import asyncio
import os
import re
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
from opentrace.core.evidence import compute_evidence_hash
from opentrace.core.ssrf import create_safe_client, validate_safe_url_async
from opentrace.modules.base import ModuleMetadata, OSINTModule

_SECRET_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("aws_access_key", "critical", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_token", "critical", re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b")),
    ("stripe_live_key", "critical", re.compile(r"\bsk_live_[0-9a-zA-Z]{16,}\b")),
    (
        "private_key_header",
        "critical",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    ),
    (
        "generic_env_secret",
        "high",
        re.compile(
            r"(?i)\b(?:API_KEY|SECRET_KEY|AWS_SECRET|DATABASE_URL|SMTP_PASSWORD)\s*[=:]\s*['\"]?[A-Za-z0-9/+=._-]{8,}"
        ),
    ),
)


def mask_secret_snippet(text: str) -> str:
    """Redact potential token/secret values in public code snippets."""
    masked = text
    for _, _, pat in _SECRET_PATTERNS:
        masked = pat.sub(lambda m: f"{m.group(0)[:6]}***REDACTED***", masked)
    return masked[:240]


def generate_bucket_candidates(target: str) -> list[dict[str, str]]:
    """Derive deterministic public cloud bucket URLs for AWS S3, GCP, Azure Blob, and DO Spaces."""
    raw = target.strip().lower().lstrip("@")
    slug_base = re.sub(r"[^a-z0-9-]", "-", raw.split(".")[0]).strip("-")
    if len(slug_base) < 2:
        return []

    slugs: list[str] = []
    for candidate in (
        slug_base,
        f"{slug_base}-backup",
        f"{slug_base}-assets",
        f"{slug_base}-dev",
        f"{slug_base}-public",
    ):
        if 3 <= len(candidate) <= 63 and candidate not in slugs:
            slugs.append(candidate)

    targets: list[dict[str, str]] = []
    for slug in slugs[:4]:
        targets.append(
            {
                "provider": "AWS S3",
                "bucket": slug,
                "url": f"https://{slug}.s3.amazonaws.com/",
            }
        )
        targets.append(
            {
                "provider": "GCP Storage",
                "bucket": slug,
                "url": f"https://storage.googleapis.com/{slug}/",
            }
        )
    # Top 2 slugs for Azure Blob & DigitalOcean Spaces
    for slug in slugs[:2]:
        az_slug = re.sub(r"[^a-z0-9]", "", slug)
        if len(az_slug) >= 3:
            targets.append(
                {
                    "provider": "Azure Blob",
                    "bucket": az_slug,
                    "url": f"https://{az_slug}.blob.core.windows.net/$web",
                }
            )
        targets.append(
            {
                "provider": "DO Spaces",
                "bucket": slug,
                "url": f"https://{slug}.nyc3.digitaloceanspaces.com/",
            }
        )
    return targets


class CloudSecretExposureModule(OSINTModule):
    """Scans public code search indexes and cloud bucket endpoints for exposure metadata."""

    @property
    def metadata(self) -> ModuleMetadata:
        return ModuleMetadata(
            id="security.cloud_secret_scanner",
            name="Cloud Buckets & Secret Exposure",
            version="1.0.0",
            supported_targets=[TargetType.web, TargetType.username],
            source_name="grep.app / GitLab / GitHub / Cloud Storage",
            source_url="https://grep.app",
            description=(
                "Searches public code indexes (grep.app, GitLab Public Search, GitHub Code Search) "
                "for leaked .env/API-key references and checks public cloud storage buckets "
                "(AWS S3, GCP Storage, Azure Blob, DO Spaces) with severity classification."
            ),
            category="security",
            access_type="public_api",
            license="MIT",
            is_free=True,
            requires_api_key=False,
            timeout=18.0,
            max_requests=20,
            limitations=[
                "GitHub Code Search requires an optional GITHUB_TOKEN in Settings for authenticated queries.",
                "Secret matches are masked before storage; private (HTTP 403) buckets are reported as existence-only metadata.",
            ],
        )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        ctx = context or {}
        inv_id = str(ctx.get("investigation_id") or "")
        observed_at = datetime.now(UTC).isoformat()
        clean = target.strip().lstrip("@")
        if not clean:
            return []

        is_domain = "." in clean and " " not in clean
        github_token = os.environ.get("GITHUB_TOKEN", "").strip()

        client_kwargs: dict[str, Any] = {
            "timeout": httpx.Timeout(6.0, connect=3.5),
            "headers": {"User-Agent": "OpenTrace-OSINT/1.0", "Accept": "application/json"},
        }
        if ctx.get("cloud_scanner_transport") is not None:
            client_kwargs["transport"] = ctx["cloud_scanner_transport"]

        code_exposures: list[dict[str, Any]] = []
        bucket_findings: list[dict[str, Any]] = []

        bucket_candidates = generate_bucket_candidates(clean)
        for item in bucket_candidates:
            await validate_safe_url_async(item["url"])

        grep_url = f"https://grep.app/api/search?q={quote(clean)}"
        gitlab_url = f"https://gitlab.com/api/v4/search?scope=blobs&search={quote(clean)}"
        await validate_safe_url_async(grep_url)
        await validate_safe_url_async(gitlab_url)

        gh_url: str | None = None
        if github_token:
            gh_url = f"https://api.github.com/search/code?q={quote(clean)}+filename:.env+OR+API_KEY&per_page=10"
            await validate_safe_url_async(gh_url)

        sem = asyncio.Semaphore(6)

        async def _check_bucket(
            client: httpx.AsyncClient, b: dict[str, str]
        ) -> dict[str, Any] | None:
            async with sem:
                try:
                    resp = await client.get(b["url"])
                except Exception:
                    return None
                if resp.status_code == 200 and any(
                    marker in resp.text[:4096]
                    for marker in (
                        "<ListBucketResult",
                        "<EnumerationResults",
                        '"kind": "storage#objects"',
                    )
                ):
                    return {
                        **b,
                        "access": "public_listable",
                        "severity": "critical",
                        "status_code": 200,
                    }
                if resp.status_code == 403:
                    return {
                        **b,
                        "access": "exists_private",
                        "severity": "info",
                        "status_code": 403,
                    }
                return None

        async with create_safe_client(**client_kwargs) as client:
            # 1. grep.app public code search
            try:
                gr = await client.get(grep_url)
                if gr.status_code == 200:
                    gd = gr.json()
                    hits = (gd.get("hits") or {}).get("hits") if isinstance(gd, dict) else None
                    if isinstance(hits, list):
                        for hit in hits[:10]:
                            if not isinstance(hit, dict):
                                continue
                            repo = ((hit.get("repo") or {}).get("raw")) or "unknown"
                            path = ((hit.get("path") or {}).get("raw")) or ""
                            snippet = str(((hit.get("content") or {}).get("snippet")) or "")
                            sev = (
                                "high"
                                if any(
                                    k in path.lower() for k in (".env", "secret", "config", "cred")
                                )
                                else "medium"
                            )
                            for _, p_sev, pat in _SECRET_PATTERNS:
                                if pat.search(snippet):
                                    sev = p_sev
                                    break
                            code_exposures.append(
                                {
                                    "source": "grep.app",
                                    "repo": repo,
                                    "path": path,
                                    "severity": sev,
                                    "snippet": mask_secret_snippet(snippet),
                                }
                            )
            except Exception:
                pass

            # 2. GitLab public blob search
            try:
                glr = await client.get(gitlab_url)
                if glr.status_code == 200:
                    gld = glr.json()
                    if isinstance(gld, list):
                        for item in gld[:10]:
                            if not isinstance(item, dict):
                                continue
                            fname = str(item.get("filename") or item.get("path") or "")
                            data_snip = str(item.get("data") or "")
                            sev = "high" if ".env" in fname.lower() else "medium"
                            for _, p_sev, pat in _SECRET_PATTERNS:
                                if pat.search(data_snip):
                                    sev = p_sev
                                    break
                            code_exposures.append(
                                {
                                    "source": "GitLab Public Search",
                                    "repo": f"project:{item.get('project_id')}",
                                    "path": fname,
                                    "severity": sev,
                                    "snippet": mask_secret_snippet(data_snip),
                                }
                            )
            except Exception:
                pass

            # 3. GitHub Code Search (optional BYOK GITHUB_TOKEN)
            if gh_url and github_token:
                try:
                    ghr = await client.get(
                        gh_url,
                        headers={
                            "Authorization": f"Bearer {github_token}",
                            "Accept": "application/vnd.github+json",
                        },
                    )
                    if ghr.status_code == 200:
                        ghd = ghr.json()
                        items = ghd.get("items") if isinstance(ghd, dict) else None
                        if isinstance(items, list):
                            for item in items[:10]:
                                if not isinstance(item, dict):
                                    continue
                                repo_obj = item.get("repository")
                                repo_full = (
                                    repo_obj.get("full_name")
                                    if isinstance(repo_obj, dict)
                                    else "github"
                                )
                                path = str(item.get("path") or "")
                                code_exposures.append(
                                    {
                                        "source": "GitHub Code Search",
                                        "repo": repo_full,
                                        "path": path,
                                        "url": item.get("html_url"),
                                        "severity": "high" if ".env" in path.lower() else "medium",
                                        "snippet": f"Matched query for {clean} in {path}",
                                    }
                                )
                except Exception:
                    pass

            # 4. Public Cloud Storage Buckets
            bucket_results = await asyncio.gather(
                *[_check_bucket(client, b) for b in bucket_candidates]
            )
            bucket_findings = [r for r in bucket_results if r is not None]

        public_buckets = [b for b in bucket_findings if b["access"] == "public_listable"]
        high_or_crit_code = [c for c in code_exposures if c["severity"] in ("critical", "high")]
        has_risk = bool(public_buckets or code_exposures)

        ev = (
            f"Cloud & Code Secret Exposure scan for {clean}: "
            f"{len(public_buckets)} public-listable bucket(s), "
            f"{len(bucket_findings)} total bucket endpoint(s), "
            f"{len(code_exposures)} public code match(es) "
            f"({len(high_or_crit_code)} high/critical)."
        )

        return [
            {
                "id": f"cloud-secret-{abs(hash(clean)) % 10**8}",
                "investigation_id": inv_id,
                "module_id": self.metadata.id,
                "source_id": self.metadata.id,
                "source_name": "Cloud Buckets & Secret Exposure",
                "source_url": grep_url,
                "public_evidence_url": grep_url,
                "target_type": TargetType.web.value if is_domain else TargetType.username.value,
                "matched_identifier": clean,
                "status": FindingStatus.found.value if has_risk else FindingStatus.info.value,
                "source_status": SourceStatus.succeeded.value,
                "verification_status": (
                    VerificationStatus.verified.value
                    if has_risk
                    else VerificationStatus.unverified.value
                ),
                "finding_type": "cloud_secret_exposure",
                "title": (
                    f"Cloud / Code Exposure Alerts ({len(public_buckets)} public buckets, {len(code_exposures)} code hits)"
                    if has_risk
                    else f"No Public Cloud or Code Leaks Found ({clean})"
                ),
                "evidence": ev,
                "observed_at": observed_at,
                "confidence": (
                    Confidence.high.value
                    if public_buckets or high_or_crit_code
                    else Confidence.low.value
                ),
                "evidence_hash": compute_evidence_hash(grep_url, 200, ev),
                "data": {
                    "target": clean,
                    "buckets_checked": len(bucket_candidates),
                    "public_listable_buckets": len(public_buckets),
                    "bucket_findings": bucket_findings,
                    "code_exposures": code_exposures,
                    "high_or_critical_count": len(public_buckets) + len(high_or_crit_code),
                },
            }
        ]
