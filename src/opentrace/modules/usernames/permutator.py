"""Username Permutation Discovery Module probing high-signal platforms for smart handle variants."""

from __future__ import annotations

import asyncio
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
from opentrace.core.stylometry import generate_username_permutations
from opentrace.modules.base import ModuleMetadata, OSINTModule

_HIGH_SIGNAL_PLATFORMS: tuple[tuple[str, str, str], ...] = (
    ("GitHub", "https://api.github.com/users/{u}", "https://github.com/{u}"),
    ("GitLab", "https://gitlab.com/api/v4/users?username={u}", "https://gitlab.com/{u}"),
    (
        "Keybase",
        "https://keybase.io/_/api/1.0/user/lookup.json?usernames={u}",
        "https://keybase.io/{u}",
    ),
    ("Dev.to", "https://dev.to/api/users/by_username?url={u}", "https://dev.to/{u}"),
)


class UsernamePermutationModule(OSINTModule):
    """Generates smart username variants and checks top developer/social APIs when enabled."""

    @property
    def metadata(self) -> ModuleMetadata:
        return ModuleMetadata(
            id="username.permutator",
            name="Smart Username Permutator",
            version="1.0.0",
            supported_targets=[TargetType.username],
            source_name="Username Permutator",
            source_url="https://github.com",
            description=(
                "Generates smart OSINT handle variations (e.g. user_dev, user.official, "
                "theuser, user99) and checks high-signal JSON APIs when enabled."
            ),
            category="social",
            access_type="public_api",
            license="MIT",
            is_free=True,
            requires_api_key=False,
            timeout=20.0,
            max_requests=24,
            limitations=[
                "Permutation matches are candidate leads requiring profile bio/avatar corroboration to confirm shared ownership.",
            ],
        )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        ctx = context or {}
        if not ctx.get("enable_username_permutations", False):
            # Still cheap: emit generated permutation candidates info when explicitly requested, or skip network sweep by default
            return []

        inv_id = str(ctx.get("investigation_id") or "")
        observed_at = datetime.now(UTC).isoformat()
        max_variants = max(1, min(int(ctx.get("permutation_limit", 6)), 12))
        variants = generate_username_permutations(target, max_variants=max_variants)
        if not variants:
            return []

        findings: list[dict[str, Any]] = []
        client_kwargs: dict[str, Any] = {
            "timeout": httpx.Timeout(5.0, connect=3.0),
            "headers": {"User-Agent": "OpenTrace-OSINT/1.0", "Accept": "application/json"},
        }
        if ctx.get("permutator_transport") is not None:
            client_kwargs["transport"] = ctx["permutator_transport"]

        sem = asyncio.Semaphore(6)

        async def _probe(
            plat: str, api_tmpl: str, web_tmpl: str, var: dict[str, str]
        ) -> dict[str, Any] | None:
            u = var["username"]
            api_url = api_tmpl.replace("{u}", quote(u, safe="._-"))
            web_url = web_tmpl.replace("{u}", quote(u, safe="._-"))
            await validate_safe_url_async(api_url)
            async with sem:
                try:
                    resp = await client.get(api_url)
                except Exception:
                    return None

            if resp.status_code != 200:
                return None
            try:
                data = resp.json()
            except Exception:
                return None

            exists = False
            display_name: str | None = None
            bio: str | None = None
            avatar_url: str | None = None
            if plat == "GitHub" and isinstance(data, dict) and data.get("login"):
                exists = True
                display_name = data.get("name")
                bio = data.get("bio")
                avatar_url = data.get("avatar_url")
            elif (
                plat == "GitLab"
                and isinstance(data, list)
                and len(data) > 0
                and isinstance(data[0], dict)
            ):
                exists = True
                display_name = data[0].get("name")
                avatar_url = data[0].get("avatar_url")
            elif plat == "Keybase" and isinstance(data, dict):
                them = data.get("them")
                if isinstance(them, list) and len(them) > 0 and them[0] is not None:
                    exists = True
            elif plat == "Dev.to" and isinstance(data, dict) and data.get("username"):
                exists = True
                display_name = data.get("name")
                bio = data.get("summary")
                avatar_url = data.get("profile_image")

            if not exists:
                return None

            ev = f"Permutation '{u}' ({var['strategy']} of '{var['base']}') found on {plat}: {web_url}"
            return {
                "id": f"perm-{plat.lower()}-{u}",
                "investigation_id": inv_id,
                "module_id": self.metadata.id,
                "source_id": f"username.permutator.{plat.lower()}",
                "source_name": f"{plat} (Permutation)",
                "source_url": web_url,
                "public_evidence_url": web_url,
                "target_type": TargetType.username.value,
                "matched_identifier": u,
                "username": u,
                "display_name": display_name,
                "status": FindingStatus.found.value,
                "source_status": SourceStatus.succeeded.value,
                "verification_status": VerificationStatus.candidate.value,
                "finding_type": "candidate_account",
                "title": f"{plat} Permutation Candidate: @{u}",
                "evidence": ev,
                "observed_at": observed_at,
                "confidence": Confidence.low.value,
                "evidence_hash": compute_evidence_hash(web_url, 200, ev),
                "data": {
                    "platform": plat,
                    "username": u,
                    "base_username": var["base"],
                    "permutation_strategy": var["strategy"],
                    "profile_url": web_url,
                    "display_name": display_name,
                    "bio": bio,
                    "avatar_url": avatar_url,
                },
            }

        async with create_safe_client(**client_kwargs) as client:
            coros = [
                _probe(plat, api_tmpl, web_tmpl, var)
                for var in variants
                for plat, api_tmpl, web_tmpl in _HIGH_SIGNAL_PLATFORMS
            ]
            for res in await asyncio.gather(*coros):
                if res is not None:
                    findings.append(res)

        return findings
