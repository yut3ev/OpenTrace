"""Maigret-compatible username discovery engine reusing MIT-licensed site definitions."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from opentrace.api.schemas.common import TargetType
from opentrace.modules.base import BaseUsernameAdapter, ModuleMetadata


@dataclass(frozen=True)
class MaigretSiteDefinition:
    """Site definition conforming to Maigret's MIT-licensed detection model."""

    name: str
    url_main: str
    url: str
    check_type: str = "status_code"  # status_code, message
    absence_strs: list[str] = field(default_factory=list)
    presence_strs: list[str] = field(default_factory=list)
    category: str = "general"
    tags: list[str] = field(default_factory=list)


class MaigretSiteAdapter(BaseUsernameAdapter):
    """Native OpenTrace adapter executing Maigret site detection definitions."""

    originating_engine: str = "maigret"

    def __init__(self, site: MaigretSiteDefinition) -> None:
        self.site = site
        self.url_pattern = site.url
        self.profile_url_pattern = site.url
        self.soft_404_indicators = list(site.absence_strs)
        self.positive_indicators = list(site.presence_strs)

    @property
    def platform_definition(self) -> dict[str, Any]:
        return {
            "engine": "maigret",
            "license": "MIT",
            "site_name": self.site.name,
            "url": self.site.url,
            "url_main": self.site.url_main,
            "check_type": self.site.check_type,
            "tags": self.site.tags,
        }

    @property
    def metadata(self) -> ModuleMetadata:
        clean_id = f"username.maigret_{self.site.name.lower().replace(' ', '_').replace('.', '_')}"
        return ModuleMetadata(
            id=clean_id,
            name=f"{self.site.name} (Maigret)",
            version="1.0.0",
            supported_targets=[TargetType.username],
            source_name=self.site.name,
            source_url=self.site.url_main,
            description=f"Public profile detection on {self.site.name} using Maigret site definition.",
            category=self.site.category,
            access_type="public_web",
            license="MIT",
            is_free=True,
            requires_api_key=False,
            timeout=8.0,
        )


def load_maigret_site_adapters() -> list[MaigretSiteAdapter]:
    """Load curated non-duplicate Maigret site definitions (MIT License)."""
    sites = [
        MaigretSiteDefinition(
            name="Habr",
            url_main="https://habr.com",
            url="https://habr.com/en/users/{username}/",
            check_type="status_code",
            absence_strs=["Page not found", "404"],
            category="developer",
            tags=["tech", "blogging"],
        ),
        MaigretSiteDefinition(
            name="SpeakerDeck",
            url_main="https://speakerdeck.com",
            url="https://speakerdeck.com/{username}",
            check_type="status_code",
            absence_strs=["The page you were looking for doesn't exist"],
            category="creative",
            tags=["presentations", "tech"],
        ),
        MaigretSiteDefinition(
            name="Holopin",
            url_main="https://www.holopin.io",
            url="https://www.holopin.io/@{username}",
            check_type="status_code",
            absence_strs=["User not found"],
            category="developer",
            tags=["badges", "opensource"],
        ),
        MaigretSiteDefinition(
            name="Ko-fi",
            url_main="https://ko-fi.com",
            url="https://ko-fi.com/{username}",
            check_type="status_code",
            absence_strs=["Page Not Found", "Something went wrong"],
            category="creator",
            tags=["creator", "funding"],
        ),
    ]
    return [MaigretSiteAdapter(s) for s in sites]
