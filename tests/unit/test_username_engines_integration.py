"""Tests proving native Maigret, Sherlock, and WhatsMyName integration and unified deduplication."""

from __future__ import annotations

from typing import Any
from urllib.parse import urlparse

import pytest
import respx
from httpx import Response

from opentrace.api.schemas.investigation import InvestigationRequest
from opentrace.core.orchestrator import InvestigationOrchestrator
from opentrace.modules.registry import ModuleRegistry, get_default_registry
from opentrace.modules.usernames.extended_social import BandcampUsernameModule
from opentrace.modules.usernames.maigret_engine import MaigretSiteAdapter, MaigretSiteDefinition
from opentrace.modules.usernames.sherlock_developer import CodewarsUsernameModule
from opentrace.modules.usernames.whatsmyname import (
    WhatsMyNameAdapter,
    WMNRule,
    get_wmn_dataset_metadata,
    update_whatsmyname_dataset,
)
from opentrace.storage.memory import MemoryStorage


def test_all_three_engines_registered_in_default_registry() -> None:
    """Verify Maigret, Sherlock, and WhatsMyName adapters are active in default registry."""
    reg = get_default_registry()
    ids = {m.metadata.id for m in reg.list_all()}
    assert "username.codewars" in ids  # Sherlock
    assert "username.wmn_bandcamp" in ids  # WhatsMyName
    assert "username.maigret_habr" in ids  # Maigret


@pytest.mark.asyncio
@respx.mock
async def test_whatsmyname_dataset_metadata_and_updater(tmp_path: Any) -> None:
    """Verify WhatsMyName dataset version tracking, attribution, and safe updater."""
    meta = get_wmn_dataset_metadata()
    assert meta["license"] == "CC-BY-SA-4.0"
    assert "WebBreacher/WhatsMyName" in meta["source_attribution"]
    assert meta["site_count"] >= 4

    target_file = tmp_path / "wmn_test.json"
    respx.get("https://example.com/wmn.json").mock(
        return_value=Response(
            200,
            json={
                "license": "CC-BY-SA-4.0",
                "sites": [
                    {
                        "name": "ExampleSite",
                        "uri_check": "https://example.com/{username}",
                        "e_code": 200,
                        "e_string": "ExampleSite",
                        "m_string": "Not Found",
                        "cat": "social",
                    }
                ],
            },
        )
    )
    updated = await update_whatsmyname_dataset(
        dataset_path=target_file, source_url="https://example.com/wmn.json"
    )
    assert updated["site_count"] == 1
    assert target_file.exists()


@pytest.mark.asyncio
@respx.mock
async def test_unified_username_scan_across_all_three_engines_with_dedup() -> None:
    """Verify one username scan invokes Sherlock, WhatsMyName, and Maigret and deduplicates overlaps."""
    reg = ModuleRegistry()
    reg.register(BandcampUsernameModule())  # opentrace_native
    reg.register(
        WhatsMyNameAdapter(
            WMNRule(
                name="Bandcamp",
                uri_check="https://{username}.bandcamp.com",
                e_code=200,
                e_string="bandcamp.com",
                m_string="Sorry, that page doesn't exist",
                category="audio",
                url_main="https://bandcamp.com",
            )
        )
    )
    reg.register(CodewarsUsernameModule())  # sherlock
    reg.register(
        MaigretSiteAdapter(
            MaigretSiteDefinition(
                name="Habr",
                url_main="https://habr.com",
                url="https://habr.com/en/users/{username}/",
                absence_strs=["Page not found"],
                category="developer",
            )
        )
    )

    respx.get("https://alice.bandcamp.com").mock(
        return_value=Response(
            200,
            text="<html><title>Alice Bandcamp</title><a href='https://bandcamp.com'>bandcamp.com</a></html>",
        )
    )
    respx.get("https://www.codewars.com/api/v1/users/alice").mock(
        return_value=Response(200, json={"username": "alice", "name": "Alice Coder"})
    )
    respx.get("https://habr.com/en/users/alice/").mock(
        return_value=Response(200, text="<html><title>alice / Habr</title></html>")
    )

    orch = InvestigationOrchestrator(registry=reg, storage=MemoryStorage())
    resp = await orch.run_investigation(InvestigationRequest(username="alice"))

    # Bandcamp appeared in both native + WhatsMyName, so 4 module runs -> 3 unified findings!
    found_findings = [f for f in resp.findings if f.status.value == "found"]
    assert len(found_findings) == 3

    bandcamp = next(
        f for f in found_findings if urlparse(f.source_url or "").netloc == "alice.bandcamp.com"
    )
    assert set(bandcamp.data["originating_engines"]) == {"opentrace_native", "whatsmyname"}
    assert len(bandcamp.data["platform_definitions"]) == 2

    codewars = next(
        f
        for f in found_findings
        if urlparse(f.source_url or "").netloc in ("codewars.com", "www.codewars.com")
    )
    assert codewars.data["originating_engine"] == "sherlock"
    assert codewars.verification_status == "verified"

    habr = next(f for f in found_findings if urlparse(f.source_url or "").netloc == "habr.com")
    assert habr.data["originating_engine"] == "maigret"
    assert habr.data["platform_definition"]["license"] == "MIT"
