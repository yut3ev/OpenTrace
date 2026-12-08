"""WhatsMyName dataset adapter with version tracking, attribution, and safe update support."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx

from opentrace.api.schemas.common import TargetType
from opentrace.core.ssrf import create_safe_client, validate_safe_url_async
from opentrace.modules.base import BaseUsernameAdapter, ModuleMetadata

DEFAULT_WMN_DATASET_PATH = (
    Path(__file__).resolve().parents[4] / "sources" / "whatsmyname_dataset.json"
)
UPSTREAM_WMN_URL = "https://raw.githubusercontent.com/WebBreacher/WhatsMyName/main/wmn-data.json"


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

    originating_engine: str = "whatsmyname"

    def __init__(self, rule: WMNRule, dataset_version: str = "2026.11.30") -> None:
        self.rule = rule
        self.dataset_version = dataset_version
        normalized_pattern = rule.uri_check.replace("{account}", "{username}").replace(
            "{user}", "{username}"
        )
        self.url_pattern = normalized_pattern
        self.profile_url_pattern = normalized_pattern
        self.soft_404_indicators = [rule.m_string] if rule.m_string else []
        self.positive_indicators = [rule.e_string] if rule.e_string else []

    @property
    def platform_definition(self) -> dict[str, Any]:
        return {
            "engine": "whatsmyname",
            "dataset_version": self.dataset_version,
            "license": "CC-BY-SA-4.0",
            "site_name": self.rule.name,
            "uri_check": self.rule.uri_check,
            "url_main": self.rule.url_main,
            "e_code": self.rule.e_code,
        }

    @property
    def metadata(self) -> ModuleMetadata:
        clean_id = f"username.wmn_{self.rule.name.lower().replace(' ', '_').replace('.', '_')}"
        return ModuleMetadata(
            id=clean_id,
            name=f"{self.rule.name} (WhatsMyName)",
            version=self.dataset_version,
            supported_targets=[TargetType.username],
            source_name=self.rule.name,
            source_url=self.rule.url_main,
            description=f"Public profile detection on {self.rule.name} via WhatsMyName dataset v{self.dataset_version}.",
            category=self.rule.category.lower() if self.rule.category else "general",
            access_type="public_web",
            license="CC-BY-SA-4.0",
            is_free=True,
            requires_api_key=False,
            timeout=8.0,
        )


def get_wmn_dataset_metadata(dataset_path: Path | None = None) -> dict[str, Any]:
    """Return version, license, and attribution metadata for the local WhatsMyName dataset."""
    path = dataset_path or DEFAULT_WMN_DATASET_PATH
    if path.exists():
        data = json.loads(path.read_text(encoding="utf-8"))
        lic = data.get("license", "CC-BY-SA-4.0")
        if isinstance(lic, list):
            lic = "CC-BY-SA-4.0"
        return {
            "dataset_name": data.get("dataset_name", "WhatsMyName"),
            "version": data.get("version", "unknown"),
            "license": lic,
            "source_attribution": data.get("source_attribution", "WebBreacher/WhatsMyName"),
            "updated_at": data.get("updated_at"),
            "site_count": len(data.get("sites", [])),
        }
    return {
        "dataset_name": "WhatsMyName",
        "version": "builtin",
        "license": "CC-BY-SA-4.0",
        "source_attribution": "WebBreacher/WhatsMyName",
        "site_count": 4,
    }


async def update_whatsmyname_dataset(
    dataset_path: Path | None = None,
    source_url: str = UPSTREAM_WMN_URL,
) -> dict[str, Any]:
    """Safely fetch and update local WhatsMyName dataset using anti-SSRF client."""
    await validate_safe_url_async(source_url)
    path = dataset_path or DEFAULT_WMN_DATASET_PATH
    async with create_safe_client(timeout=httpx.Timeout(10.0, connect=4.0)) as client:
        res = await client.get(source_url)
    res.raise_for_status()
    payload = res.json()
    sites = payload.get("sites", [])
    normalized_sites = [
        {
            "name": s["name"],
            "uri_check": s["uri_check"],
            "e_code": int(s.get("e_code", 200)),
            "e_string": str(s.get("e_string", "")),
            "m_string": str(s.get("m_string", "")),
            "category": str(s.get("cat", s.get("category", "general"))),
            "url_main": str(s.get("url_main", s.get("uri_check", ""))),
        }
        for s in sites
        if isinstance(s, dict) and s.get("name") and s.get("uri_check")
    ]
    out = {
        "dataset_name": "WhatsMyName Dataset",
        "version": datetime.now(UTC).strftime("%Y.%m.%d"),
        "license": payload.get("license", "CC-BY-SA-4.0"),
        "source_attribution": "WebBreacher/WhatsMyName",
        "updated_at": datetime.now(UTC).isoformat(),
        "sites": normalized_sites,
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(out, indent=2), encoding="utf-8")
    return {"version": out["version"], "site_count": len(normalized_sites)}


def load_curated_wmn_rules(dataset_path: Path | None = None) -> list[WhatsMyNameAdapter]:
    """Load WhatsMyName rules from local versioned dataset with builtin fallback."""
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

    path = dataset_path or DEFAULT_WMN_DATASET_PATH
    if path.exists():
        data = json.loads(path.read_text(encoding="utf-8"))
        version = str(data.get("version", "2026.11.30"))
        rules = [
            WMNRule(
                name=s["name"],
                uri_check=s["uri_check"],
                e_code=int(s.get("e_code", 200)),
                e_string=str(s.get("e_string", "")),
                m_string=str(s.get("m_string", "")),
                category=str(s.get("category", "general")),
                url_main=str(s.get("url_main", "")),
            )
            for s in data.get("sites", [])
            if isinstance(s, dict) and s.get("name") and s.get("uri_check")
        ]
        if rules:
            existing_names = {r.name.lower() for r in rules}
            for fb in rules_data:
                if fb.name.lower() not in existing_names:
                    rules.append(fb)
            return [WhatsMyNameAdapter(r, dataset_version=version) for r in rules]

    return [WhatsMyNameAdapter(r) for r in rules_data]
