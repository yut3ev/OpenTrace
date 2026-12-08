"""Extended developer platform adapters: Codeberg, Hashnode, Kaggle, Replit, SourceForge, Packagist, RubyGems, Crates.io, StackExchange."""

from __future__ import annotations

from typing import Any

from opentrace.api.schemas.common import TargetType
from opentrace.modules.base import BaseUsernameAdapter, ModuleMetadata


class CodebergUsernameModule(BaseUsernameAdapter):
    """Verifies public profiles on Codeberg (Gitea-based open-source forge)."""

    metadata = ModuleMetadata(
        id="username.codeberg",
        name="Codeberg",
        version="1.0.0",
        supported_targets=[TargetType.username],
        source_name="Codeberg",
        source_url="https://codeberg.org/{username}",
        description="Public developer profile and repositories on Codeberg open forge.",
        category="developer",
        access_type="public_api",
        limitations=["Unauthenticated rate limits apply"],
    )
    url_pattern = "https://codeberg.org/api/v1/users/{username}"
    profile_url_pattern = "https://codeberg.org/{username}"
    is_json_api = True
    json_required_keys = ["id", "username"]


class HashnodeUsernameModule(BaseUsernameAdapter):
    """Verifies public technical blogging profiles on Hashnode."""

    metadata = ModuleMetadata(
        id="username.hashnode",
        name="Hashnode",
        version="1.0.0",
        supported_targets=[TargetType.username],
        source_name="Hashnode",
        source_url="https://hashnode.com/@{username}",
        description="Technical blogging and developer publication profile on Hashnode.",
        category="developer",
        access_type="public_web",
        limitations=["Custom domains may mask direct profile links"],
    )
    url_pattern = "https://hashnode.com/@{username}"
    soft_404_indicators = ["User not found", "This page could not be found", "404 - Page not found"]


class KaggleUsernameModule(BaseUsernameAdapter):
    """Verifies data science and machine learning practitioner profiles on Kaggle."""

    metadata = ModuleMetadata(
        id="username.kaggle",
        name="Kaggle",
        version="1.0.0",
        supported_targets=[TargetType.username],
        source_name="Kaggle",
        source_url="https://www.kaggle.com/{username}",
        description="Public Kaggle profile, competitions rank, and datasets.",
        category="developer",
        access_type="public_web",
        limitations=["Profile privacy settings can limit public visibility"],
    )
    url_pattern = "https://www.kaggle.com/{username}"
    soft_404_indicators = ["We couldn't find that page", "User not found", "404"]


class ReplitUsernameModule(BaseUsernameAdapter):
    """Verifies public developer coding profiles on Replit."""

    metadata = ModuleMetadata(
        id="username.replit",
        name="Replit",
        version="1.0.0",
        supported_targets=[TargetType.username],
        source_name="Replit",
        source_url="https://replit.com/@{username}",
        description="Public Replit software developer profile and repls.",
        category="developer",
        access_type="public_web",
        limitations=["Private repls are hidden"],
    )
    url_pattern = "https://replit.com/@{username}"
    soft_404_indicators = ["Not Found", "User does not exist", "404"]


class SourceForgeUsernameModule(BaseUsernameAdapter):
    """Verifies open-source developer project maintainers on SourceForge."""

    metadata = ModuleMetadata(
        id="username.sourceforge",
        name="SourceForge",
        version="1.0.0",
        supported_targets=[TargetType.username],
        source_name="SourceForge",
        source_url="https://sourceforge.net/u/{username}/profile/",
        description="SourceForge open-source developer profile and maintained projects.",
        category="developer",
        access_type="public_web",
        limitations=["Legacy account pages may contain minimal information"],
    )
    url_pattern = "https://sourceforge.net/u/{username}/profile/"
    soft_404_indicators = ["Page Not Found", "User not found", "No user found"]


class PackagistUsernameModule(BaseUsernameAdapter):
    """Verifies PHP package authors and vendors on Packagist / Composer."""

    metadata = ModuleMetadata(
        id="username.packagist",
        name="Packagist",
        version="1.0.0",
        supported_targets=[TargetType.username],
        source_name="Packagist",
        source_url="https://packagist.org/packages/list.json?vendor={username}",
        description="PHP Composer package author and vendor registry entry.",
        category="developer",
        access_type="public_api",
        limitations=["Only indexes users who published public PHP packages"],
    )
    url_pattern = "https://packagist.org/packages/list.json?vendor={username}"
    profile_url_pattern = "https://packagist.org/packages/{username}/"
    is_json_api = True
    soft_404_indicators = ['"packageNames":[]', '"packageNames": []']

    def extract_profile_data(self, response: Any, username: str) -> dict[str, Any]:
        try:
            data = response.json()
            package_names = data.get("packageNames", [])
            return {
                "username": username,
                "profile_url": self.get_profile_url(username),
                "packages": package_names,
                "package_count": len(package_names),
            }
        except Exception:
            return super().extract_profile_data(response, username)


class RubyGemsUsernameModule(BaseUsernameAdapter):
    """Verifies Ruby gem authors on RubyGems package registry."""

    metadata = ModuleMetadata(
        id="username.rubygems",
        name="RubyGems",
        version="1.0.0",
        supported_targets=[TargetType.username],
        source_name="RubyGems",
        source_url="https://rubygems.org/profiles/{username}",
        description="Ruby gems author profile and published packages.",
        category="developer",
        access_type="public_api",
        limitations=["Returns 404 if user has published no public gems"],
    )
    url_pattern = "https://rubygems.org/api/v1/owners/{username}/gems.json"
    profile_url_pattern = "https://rubygems.org/profiles/{username}"
    is_json_api = True


class CratesIoUsernameModule(BaseUsernameAdapter):
    """Verifies Rust package authors on Crates.io package registry."""

    metadata = ModuleMetadata(
        id="username.cratesio",
        name="Crates.io",
        version="1.0.0",
        supported_targets=[TargetType.username],
        source_name="Crates.io",
        source_url="https://crates.io/users/{username}",
        description="Rust crates author profile and published crates on Crates.io.",
        category="developer",
        access_type="public_api",
        limitations=["Strict user-agent header required by crates.io terms"],
    )
    url_pattern = "https://crates.io/api/v1/users/{username}"
    profile_url_pattern = "https://crates.io/users/{username}"
    is_json_api = True
    custom_headers = {"User-Agent": "OpenTrace-OSINT/1.0 (research; contact@opentrace-osint.local)"}
    json_required_keys = ["user"]


class StackExchangeUsernameModule(BaseUsernameAdapter):
    """Searches Stack Overflow / Stack Exchange network public developer profiles."""

    metadata = ModuleMetadata(
        id="username.stackexchange",
        name="Stack Overflow",
        version="1.0.0",
        supported_targets=[TargetType.username],
        source_name="Stack Overflow",
        source_url="https://stackoverflow.com/users",
        description="Public developer reputation, answers, and profile on Stack Overflow network.",
        category="developer",
        access_type="public_api",
        limitations=["Stack Exchange API throttle applies to unauthenticated requests"],
    )
    url_pattern = "https://api.stackexchange.com/2.3/users?inname={username}&site=stackoverflow"
    profile_url_pattern = "https://stackoverflow.com/users/{username}"
    is_json_api = True

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        import uuid
        from datetime import UTC, datetime

        import httpx

        from opentrace.api.schemas.common import (
            Confidence,
            FindingStatus,
            SourceStatus,
            TargetType,
            VerificationStatus,
        )
        from opentrace.config import get_settings
        from opentrace.core.evidence import compute_evidence_hash
        from opentrace.core.ssrf import create_safe_client, validate_safe_url_async

        settings = get_settings()
        inv_id = (context or {}).get("investigation_id", "")
        observed_at = datetime.now(UTC)
        fid = str(uuid.uuid4())
        url = self.url_pattern.format(username=target)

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
            "source_url": f"https://stackoverflow.com/users?tab=users&filter={target}",
            "limitations": self.metadata.limitations,
        }

        try:
            await validate_safe_url_async(url)
            headers = {"User-Agent": settings.user_agent, "Accept": "application/json"}
            async with create_safe_client(timeout=httpx.Timeout(8.0), headers=headers) as client:
                res = await client.get(url)

            if res.status_code == 200:
                data = res.json()
                items = data.get("items", [])
                exact_match = None
                for item in items:
                    if item.get("display_name", "").lower() == target.lower():
                        exact_match = item
                        break

                if exact_match and exact_match.get("link"):
                    profile_url = exact_match["link"]
                    return [
                        {
                            **base,
                            "status": FindingStatus.found.value,
                            "source_status": SourceStatus.succeeded.value,
                            "verification_status": VerificationStatus.verified.value,
                            "finding_type": "verified_account",
                            "url_verification_status": "verified_profile",
                            "source_url": profile_url,
                            "profile_url": profile_url,
                            "title": f"Stack Overflow profile verified for '{target}'",
                            "evidence": f"Confirmed public user account at {profile_url} (reputation {exact_match.get('reputation', 0)}).",
                            "confidence": Confidence.high.value,
                            "confidence_reasons": [
                                "Exact username matched in official StackExchange user API response"
                            ],
                            "data": {
                                "username": target,
                                "display_name": exact_match.get("display_name"),
                                "reputation": exact_match.get("reputation"),
                                "profile_url": profile_url,
                                "avatar_url": exact_match.get("profile_image"),
                                "location": exact_match.get("location"),
                                "account_id": str(exact_match.get("user_id", "")),
                            },
                            "evidence_hash": compute_evidence_hash(
                                url, 200, str(exact_match.get("user_id"))
                            ),
                        }
                    ]

                return [
                    {
                        **base,
                        "status": FindingStatus.not_found.value,
                        "source_status": SourceStatus.no_match.value,
                        "verification_status": VerificationStatus.unverified.value,
                        "finding_type": "not_found",
                        "url_verification_status": "not_found",
                        "title": f"No Stack Overflow profile for '{target}'",
                        "evidence": f"StackExchange API returned 0 exact user matches for '{target}'.",
                        "confidence": Confidence.high.value,
                        "confidence_reasons": [
                            "StackExchange API returned empty or non-matching user list"
                        ],
                        "data": {"status_code": 200, "item_count": len(items)},
                        "evidence_hash": compute_evidence_hash(url, 200, "0"),
                    }
                ]

            elif res.status_code == 429:
                return [
                    {
                        **base,
                        "status": FindingStatus.unknown.value,
                        "source_status": SourceStatus.rate_limited.value,
                        "verification_status": VerificationStatus.unverified.value,
                        "finding_type": "rate_limited",
                        "url_verification_status": "unavailable",
                        "title": "Stack Overflow API rate limit reached",
                        "evidence": "HTTP 429 throttle from StackExchange API.",
                        "confidence": Confidence.none.value,
                        "confidence_reasons": ["API throttle limit"],
                        "data": {"status_code": 429},
                        "evidence_hash": compute_evidence_hash(url, 429, None),
                    }
                ]
            else:
                return [
                    {
                        **base,
                        "status": FindingStatus.unknown.value,
                        "source_status": SourceStatus.unavailable.value,
                        "verification_status": VerificationStatus.unverified.value,
                        "finding_type": "unavailable",
                        "url_verification_status": "unavailable",
                        "title": f"Stack Overflow API returned HTTP {res.status_code}",
                        "evidence": f"Unexpected HTTP status {res.status_code} from StackExchange API.",
                        "confidence": Confidence.none.value,
                        "confidence_reasons": ["Remote API error"],
                        "data": {"status_code": res.status_code},
                        "evidence_hash": compute_evidence_hash(url, res.status_code, None),
                    }
                ]
        except Exception as exc:
            return [
                {
                    **base,
                    "status": FindingStatus.error.value,
                    "source_status": SourceStatus.error.value,
                    "verification_status": VerificationStatus.unverified.value,
                    "finding_type": "error",
                    "url_verification_status": "verification_error",
                    "title": "Error connecting to Stack Overflow API",
                    "evidence": f"Request failed: {type(exc).__name__}: {str(exc)}",
                    "confidence": Confidence.none.value,
                    "confidence_reasons": ["Transport exception"],
                    "data": {"error": str(exc)},
                    "evidence_hash": compute_evidence_hash(url, None, "error"),
                }
            ]
