"""Source Adapter Capabilities, Field Declarations, and Operational State Registry."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any


class OperationalState(StrEnum):
    """Explicit operational state of an OSINT source adapter."""

    registered = "registered"
    implemented = "implemented"
    configured = "configured"
    reachable = "reachable"
    operational = "operational"
    degraded = "degraded"
    unavailable = "unavailable"


@dataclass
class AdapterCapability:
    """Capability descriptor declaring supported attributes and legal access boundaries."""

    adapter_id: str
    platform_name: str
    supported_fields: list[str] = field(default_factory=list)
    official_api: bool = False
    requires_auth: bool = False
    public_fields: list[str] = field(default_factory=list)
    authorized_only_fields: list[str] = field(default_factory=list)
    rate_limit_per_minute: int = 60
    collection_method: str = "http_public"  # official_api, public_web, dns, cert_transparency
    platform_restrictions: list[str] = field(default_factory=list)
    last_verified: datetime = field(default_factory=lambda: datetime.now(UTC))
    state: OperationalState = OperationalState.operational

    def to_dict(self) -> dict[str, Any]:
        return {
            "adapter_id": self.adapter_id,
            "platform_name": self.platform_name,
            "supported_fields": self.supported_fields,
            "official_api": self.official_api,
            "requires_auth": self.requires_auth,
            "public_fields": self.public_fields,
            "authorized_only_fields": self.authorized_only_fields,
            "rate_limit_per_minute": self.rate_limit_per_minute,
            "collection_method": self.collection_method,
            "platform_restrictions": self.platform_restrictions,
            "last_verified": self.last_verified.isoformat(),
            "state": self.state.value,
        }


# Default capability registry with standard profile attribute declarations
CAPABILITY_REGISTRY: dict[str, AdapterCapability] = {
    "username.github": AdapterCapability(
        adapter_id="username.github",
        platform_name="GitHub",
        supported_fields=[
            "username",
            "account_id",
            "display_name",
            "avatar_url",
            "bio",
            "location",
            "website",
            "public_repos",
            "followers",
            "following",
            "created_at",
            "updated_at",
        ],
        official_api=True,
        requires_auth=False,
        public_fields=[
            "username",
            "account_id",
            "display_name",
            "avatar_url",
            "bio",
            "location",
            "website",
            "public_repos",
            "followers",
            "following",
            "created_at",
        ],
        rate_limit_per_minute=60,
        collection_method="official_api",
        platform_restrictions=["Unauthenticated rate limit 60 requests/hr per IP"],
        state=OperationalState.operational,
    ),
    "username.gitlab": AdapterCapability(
        adapter_id="username.gitlab",
        platform_name="GitLab",
        supported_fields=[
            "username",
            "account_id",
            "display_name",
            "avatar_url",
            "bio",
            "location",
            "website",
            "work_information",
            "created_at",
        ],
        official_api=True,
        requires_auth=False,
        public_fields=[
            "username",
            "account_id",
            "display_name",
            "avatar_url",
            "bio",
            "location",
            "website",
            "created_at",
        ],
        rate_limit_per_minute=100,
        collection_method="official_api",
        state=OperationalState.operational,
    ),
    "email.gravatar": AdapterCapability(
        adapter_id="email.gravatar",
        platform_name="Gravatar",
        supported_fields=[
            "avatar_url",
            "display_name",
            "profile_url",
            "location",
            "verified_accounts",
        ],
        official_api=True,
        requires_auth=False,
        public_fields=["avatar_url", "display_name", "profile_url", "location"],
        rate_limit_per_minute=120,
        collection_method="official_api",
        state=OperationalState.operational,
    ),
    "web.domain_intelligence": AdapterCapability(
        adapter_id="web.domain_intelligence",
        platform_name="Domain & CT Intelligence",
        supported_fields=["resolved_ips", "subdomains", "tls_certificates", "security_txt"],
        official_api=False,
        requires_auth=False,
        public_fields=["resolved_ips", "subdomains", "tls_certificates"],
        rate_limit_per_minute=30,
        collection_method="cert_transparency",
        state=OperationalState.operational,
    ),
}


def get_adapter_capability(adapter_id: str, platform_name: str = "") -> AdapterCapability:
    """Retrieve capability descriptor or generate safe default for standard public web adapters."""
    if adapter_id in CAPABILITY_REGISTRY:
        return CAPABILITY_REGISTRY[adapter_id]

    return AdapterCapability(
        adapter_id=adapter_id,
        platform_name=platform_name or adapter_id,
        supported_fields=["username", "profile_url", "display_name", "bio", "avatar_url"],
        official_api=False,
        requires_auth=False,
        public_fields=["username", "profile_url", "display_name", "bio", "avatar_url"],
        rate_limit_per_minute=60,
        collection_method="public_web",
        state=OperationalState.operational,
    )
