"""GitHub public profile checking module."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

import httpx

from opentrace.api.schemas.common import Confidence, FindingStatus, TargetType
from opentrace.config import get_settings
from opentrace.core.evidence import compute_evidence_hash
from opentrace.modules.base import ModuleMetadata, OSINTModule


class GitHubUsernameModule(OSINTModule):
    """Checks public GitHub profiles using the GitHub REST API."""

    _metadata = ModuleMetadata(
        id="username.github",
        name="GitHub Public Profile",
        version="0.1.0",
        supported_targets=[TargetType.username],
        source_name="GitHub",
        source_url="https://api.github.com/users/{username}",
        description="Queries public GitHub user profiles via the public REST API.",
        enabled=True,
        implementation_status="implemented",
        limitations=[
            "Rate-limited to 60 requests/hr unauthenticated.",
            "Profile existence does not confirm real identity or ownership.",
        ],
        timeout=10.0,
        max_requests=1,
    )

    @property
    def metadata(self) -> ModuleMetadata:
        return self._metadata

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        settings = get_settings()
        inv_id = (context or {}).get("investigation_id", "")
        observed_at = datetime.now(UTC)
        url = f"https://api.github.com/users/{target}"
        headers = {
            "User-Agent": settings.user_agent,
            "Accept": "application/vnd.github.v3+json",
        }

        finding_id = str(uuid.uuid4())
        base_finding: dict[str, Any] = {
            "id": finding_id,
            "investigation_id": inv_id,
            "module_id": self.metadata.id,
            "module_version": self.metadata.version,
            "target_type": TargetType.username.value,
            "observed_at": observed_at,
            "source_name": self.metadata.source_name,
            "source_url": f"https://github.com/{target}",
        }

        try:
            from opentrace.core.ssrf import create_safe_client, validate_safe_url_async

            await validate_safe_url_async(url)
            async with create_safe_client(
                timeout=httpx.Timeout(self.metadata.timeout, connect=5.0),
                headers=headers,
            ) as client:
                response = await client.get(url)

            status_code = response.status_code
            if status_code == 200:
                body = response.json()
                profile_url = body.get("html_url", f"https://github.com/{target}")
                public_data = {
                    "username": body.get("login"),
                    "login": body.get("login"),
                    "account_id": str(body.get("id")) if body.get("id") else None,
                    "name": body.get("name"),
                    "display_name": body.get("name") or body.get("login"),
                    "avatar_url": body.get("avatar_url"),
                    "bio": body.get("bio"),
                    "company": body.get("company"),
                    "website": body.get("blog"),
                    "location": body.get("location"),
                    "public_repos": body.get("public_repos"),
                    "public_gists": body.get("public_gists"),
                    "followers": body.get("followers"),
                    "following": body.get("following"),
                    "created_at": body.get("created_at"),
                    "updated_at": body.get("updated_at"),
                    "account_type": body.get("type", "User"),
                    "profile_url": profile_url,
                }
                summary = f"GitHub profile exists for '{target}'"
                ev_hash = compute_evidence_hash(profile_url, status_code, summary)
                return [
                    {
                        **base_finding,
                        "status": FindingStatus.found.value,
                        "source_status": "succeeded",
                        "verification_status": "verified",
                        "title": f"GitHub user '{target}' found",
                        "evidence": f"Public profile returned HTTP 200 at {url}.",
                        "confidence": Confidence.high.value,
                        "source_url": profile_url,
                        "display_name": public_data["display_name"],
                        "username": public_data["username"],
                        "profile_url": profile_url,
                        "data": public_data,
                        "evidence_hash": ev_hash,
                    }
                ]
            elif status_code == 404:
                summary = f"GitHub user '{target}' not found"
                ev_hash = compute_evidence_hash(url, status_code, summary)
                return [
                    {
                        **base_finding,
                        "status": FindingStatus.not_found.value,
                        "title": f"GitHub user '{target}' not found",
                        "evidence": f"API returned HTTP 404 Not Found at {url}.",
                        "confidence": Confidence.medium.value,
                        "data": {"status_code": 404},
                        "evidence_hash": ev_hash,
                    }
                ]
            elif status_code in (401, 403, 429):
                evidence_text = (
                    "Rate limit reached or access restricted"
                    if status_code in (403, 429)
                    else "Unauthorized"
                )
                summary = f"GitHub API check restricted ({status_code})"
                ev_hash = compute_evidence_hash(url, status_code, summary)
                return [
                    {
                        **base_finding,
                        "status": FindingStatus.unknown.value,
                        "title": f"GitHub check restricted for '{target}'",
                        "evidence": f"{evidence_text} (HTTP {status_code}). Result is unknown.",
                        "confidence": Confidence.none.value,
                        "data": {"status_code": status_code},
                        "evidence_hash": ev_hash,
                    }
                ]
            else:
                summary = f"GitHub unexpected status {status_code}"
                ev_hash = compute_evidence_hash(url, status_code, summary)
                return [
                    {
                        **base_finding,
                        "status": FindingStatus.unknown.value,
                        "title": f"GitHub check returned unexpected status {status_code}",
                        "evidence": f"HTTP {status_code} received from {url}.",
                        "confidence": Confidence.none.value,
                        "data": {"status_code": status_code},
                        "evidence_hash": ev_hash,
                    }
                ]

        except httpx.TimeoutException:
            ev_hash = compute_evidence_hash(url, None, "timeout")
            return [
                {
                    **base_finding,
                    "status": FindingStatus.unknown.value,
                    "title": f"GitHub check timed out for '{target}'",
                    "evidence": f"Connection timed out after {self.metadata.timeout}s.",
                    "confidence": Confidence.none.value,
                    "data": {"error": "timeout"},
                    "evidence_hash": ev_hash,
                }
            ]
        except Exception as exc:
            ev_hash = compute_evidence_hash(url, None, f"error: {str(exc)}")
            return [
                {
                    **base_finding,
                    "status": FindingStatus.unknown.value,
                    "title": f"GitHub check failed for '{target}'",
                    "evidence": f"Network or client error: {type(exc).__name__}: {str(exc)}",
                    "confidence": Confidence.none.value,
                    "data": {"error": str(exc)},
                    "evidence_hash": ev_hash,
                }
            ]
