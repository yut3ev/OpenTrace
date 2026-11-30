"""Blackbird and User-Scanner unique platform adapters integrated cleanly into OpenTrace."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from opentrace.api.schemas.common import TargetType
from opentrace.modules.base import BaseUsernameAdapter, ModuleMetadata


@dataclass(frozen=True)
class UniquePlatformRule:
    module_id: str
    name: str
    url: str
    url_main: str
    soft_404: list[str]
    category: str
    engine: str
    license_name: str
    is_json: bool = False


class BlackbirdAdapter(BaseUsernameAdapter):
    """Native OpenTrace adapter reusing unique Blackbird platform detection rules (MIT)."""

    originating_engine: str = "blackbird"

    def __init__(self, rule: UniquePlatformRule) -> None:
        self.rule = rule
        self.url_pattern = rule.url
        self.profile_url_pattern = rule.url
        self.soft_404_indicators = list(rule.soft_404)
        self.is_json_api = rule.is_json

    @property
    def platform_definition(self) -> dict[str, Any]:
        return {
            "engine": "blackbird",
            "license": self.rule.license_name,
            "site_name": self.rule.name,
            "url": self.rule.url,
            "url_main": self.rule.url_main,
        }

    @property
    def metadata(self) -> ModuleMetadata:
        return ModuleMetadata(
            id=self.rule.module_id,
            name=f"{self.rule.name} (Blackbird)",
            version="1.0.0",
            supported_targets=[TargetType.username],
            source_name=self.rule.name,
            source_url=self.rule.url_main,
            description=f"Unique platform detection on {self.rule.name} via Blackbird rule.",
            category=self.rule.category,
            access_type="public_web",
            license=self.rule.license_name,
            is_free=True,
            requires_api_key=False,
            timeout=8.0,
        )


class UserScannerAdapter(BaseUsernameAdapter):
    """Native OpenTrace adapter reusing unique User-Scanner structured profile rules (MIT)."""

    originating_engine: str = "user_scanner"

    def __init__(self, rule: UniquePlatformRule) -> None:
        self.rule = rule
        self.url_pattern = rule.url
        self.profile_url_pattern = rule.url
        self.soft_404_indicators = list(rule.soft_404)
        self.is_json_api = rule.is_json

    @property
    def platform_definition(self) -> dict[str, Any]:
        return {
            "engine": "user_scanner",
            "license": self.rule.license_name,
            "site_name": self.rule.name,
            "url": self.rule.url,
            "url_main": self.rule.url_main,
        }

    @property
    def metadata(self) -> ModuleMetadata:
        return ModuleMetadata(
            id=self.rule.module_id,
            name=f"{self.rule.name} (User-Scanner)",
            version="1.0.0",
            supported_targets=[TargetType.username],
            source_name=self.rule.name,
            source_url=self.rule.url_main,
            description=f"Structured public profile enrichment on {self.rule.name} via User-Scanner rule.",
            category=self.rule.category,
            access_type="public_web",
            license=self.rule.license_name,
            is_free=True,
            requires_api_key=False,
            timeout=8.0,
        )


def load_blackbird_and_userscanner_adapters() -> list[BaseUsernameAdapter]:
    """Load deduplicated unique adapters from Blackbird and User-Scanner."""
    blackbird_rules = [
        UniquePlatformRule(
            module_id="username.blackbird_dailymotion",
            name="Dailymotion",
            url="https://www.dailymotion.com/{username}",
            url_main="https://www.dailymotion.com",
            soft_404=["Page not found", "404"],
            category="media",
            engine="blackbird",
            license_name="MIT",
        ),
        UniquePlatformRule(
            module_id="username.blackbird_giphy",
            name="GIPHY",
            url="https://giphy.com/channel/{username}",
            url_main="https://giphy.com",
            soft_404=["Error 404", "Not Found"],
            category="media",
            engine="blackbird",
            license_name="MIT",
        ),
        UniquePlatformRule(
            module_id="username.blackbird_rumble",
            name="Rumble",
            url="https://rumble.com/user/{username}",
            url_main="https://rumble.com",
            soft_404=["404 - Page Not Found"],
            category="media",
            engine="blackbird",
            license_name="MIT",
        ),
    ]
    userscanner_rules = [
        UniquePlatformRule(
            module_id="username.userscanner_peerlist",
            name="Peerlist",
            url="https://peerlist.io/{username}",
            url_main="https://peerlist.io",
            soft_404=["404", "Profile not found"],
            category="developer",
            engine="user_scanner",
            license_name="MIT",
        ),
        UniquePlatformRule(
            module_id="username.userscanner_slides",
            name="Slides",
            url="https://slides.com/{username}",
            url_main="https://slides.com",
            soft_404=["Page Not Found"],
            category="creative",
            engine="user_scanner",
            license_name="MIT",
        ),
    ]
    adapters: list[BaseUsernameAdapter] = [BlackbirdAdapter(r) for r in blackbird_rules]
    adapters.extend(UserScannerAdapter(r) for r in userscanner_rules)
    return adapters
