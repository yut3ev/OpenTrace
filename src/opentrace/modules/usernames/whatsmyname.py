"""WhatsMyName dataset adapter loading curated detection heuristics into OpenTrace."""

from __future__ import annotations

from dataclasses import dataclass

from opentrace.api.schemas.common import TargetType
from opentrace.modules.base import BaseUsernameAdapter, ModuleMetadata


@dataclass
class WMNRule:
    name: str
    uri_check: str
    e_code: int
    e_string: str
    m_string: str
    category: str
    url_main: str


class WhatsMyNameAdapter(BaseUsernameAdapter):
    """Adapter executing a curated WhatsMyName site definition rule."""

    def __init__(self, rule: WMNRule) -> None:
        self.rule = rule
        self.url_pattern = rule.uri_check
        self.profile_url_pattern = rule.uri_check
        self.soft_404_indicators = [rule.m_string] if rule.m_string else []
        self.positive_indicators = [rule.e_string] if rule.e_string else []

    @property
    def metadata(self) -> ModuleMetadata:
        clean_id = f"username.wmn_{self.rule.name.lower().replace(' ', '_').replace('.', '_')}"
        return ModuleMetadata(
            id=clean_id,
            name=f"{self.rule.name} (WhatsMyName)",
            version="1.0.0",
            supported_targets=[TargetType.username],
            source_name=self.rule.name,
            source_url=self.rule.url_main,
            description=f"Public profile detection on {self.rule.name} via WhatsMyName curated rule.",
            category=self.rule.category.lower() if self.rule.category else "general",
            access_type="public_web",
            is_free=True,
            requires_api_key=False,
            timeout=8.0,
        )


def load_curated_wmn_rules() -> list[WhatsMyNameAdapter]:
    """Load core curated WhatsMyName rules for notable platforms."""
    # Curated subset of high-signal WhatsMyName verified definitions
    rules_data = [
        WMNRule(
            name="Bandcamp",
            uri_check="https://bandcamp.com/{username}",
            e_code=200,
            e_string="bandcamp.com",
            m_string="Sorry, that page doesn't exist",
            category="audio",
            url_main="https://bandcamp.com",
        ),
        WMNRule(
            name="Letterboxd",
            uri_check="https://letterboxd.com/{username}/",
            e_code=200,
            e_string="letterboxd.com",
            m_string="Page not found",
            category="media",
            url_main="https://letterboxd.com",
        ),
        WMNRule(
            name="ArchiveOrg",
            uri_check="https://archive.org/details/@{username}",
            e_code=200,
            e_string="archive.org",
            m_string="cannot be found",
            category="academic",
            url_main="https://archive.org",
        ),
        WMNRule(
            name="KeybasePublic",
            uri_check="https://keybase.io/{username}",
            e_code=200,
            e_string="keybase.io",
            m_string="404 - Not Found",
            category="security",
            url_main="https://keybase.io",
        ),
    ]
    return [WhatsMyNameAdapter(r) for r in rules_data]
