"""Unit tests for the No-Code Custom OSINT Source Builder (spec, dynamic module, persistence, API)."""

from __future__ import annotations

from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from opentrace.api.app import app
from opentrace.api.schemas.common import TargetType
from opentrace.core.custom_sources import (
    CustomSourceSpec,
    DynamicCustomSourceModule,
    delete_custom_source,
    extract_json_dot_path,
    list_custom_sources,
    run_custom_source_sandbox_test,
    save_custom_source,
)
from opentrace.modules.registry import get_default_registry


def test_spec_validation_and_json_dot_path() -> None:
    spec = CustomSourceSpec(
        id="my_api",
        name="My Custom API",
        target_type=TargetType.username,
        url_template="https://api.example.org/users/{target}",
        match_mode="json_key",
        match_expression="user.login",
    )
    assert spec.id == "custom.my_api"
    assert extract_json_dot_path({"user": {"login": "alice"}}, "user.login") == "alice"
    assert extract_json_dot_path({"items": [{"name": "first"}]}, "items.0.name") == "first"

    with pytest.raises(ValueError):
        CustomSourceSpec(
            id="bad",
            name="Bad URL",
            url_template="https://api.example.org/users/no-placeholder",
        )


@pytest.mark.asyncio
async def test_dynamic_custom_source_json_and_regex_modes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def _noop(_u: str) -> None:
        return None

    monkeypatch.setattr("opentrace.core.custom_sources.validate_safe_url_async", _noop)

    def _handler(req: httpx.Request) -> httpx.Response:
        u = str(req.url)
        if "/users/alice.json" in u:
            return httpx.Response(
                200,
                headers={"content-type": "application/json"},
                json={"id": "alice", "profile": {"display": "Alice Dev", "bio": "OSINT Builder"}},
            )
        if "/users/ghost.json" in u:
            return httpx.Response(200, text="User not found")
        if "/u/alice" in u:
            return httpx.Response(
                200,
                text="<html><title>Profile: Alice Sec</title><h1>@alice</h1></html>",
            )
        return httpx.Response(404)

    transport = httpx.MockTransport(_handler)

    json_spec = CustomSourceSpec(
        id="hn_demo",
        name="HN Demo",
        target_type=TargetType.username,
        url_template="https://demo.test/users/{target}.json",
        match_mode="json_key",
        match_expression="id",
        absent_text="User not found",
        extract_fields={"display_name": "profile.display", "bio": "profile.bio"},
    )
    res_hit = await run_custom_source_sandbox_test(json_spec, "alice", transport=transport)
    assert res_hit["matched"] is True
    assert res_hit["findings"][0]["data"]["display_name"] == "Alice Dev"
    assert res_hit["findings"][0]["data"]["bio"] == "OSINT Builder"

    # Soft-404 absent_text guard
    res_miss = await run_custom_source_sandbox_test(json_spec, "ghost", transport=transport)
    assert res_miss["matched"] is False

    # Regex HTML extraction mode
    html_spec = CustomSourceSpec(
        id="html_demo",
        name="HTML Demo",
        target_type=TargetType.username,
        url_template="https://demo.test/u/{target}",
        match_mode="regex",
        match_expression=r"<h1>@alice</h1>",
        extract_fields={"display_name": r"re:<title>Profile:\s*([^<]+)</title>"},
    )
    mod = DynamicCustomSourceModule(html_spec)
    findings = await mod.run("alice", {"custom_source_transport": transport})
    assert len(findings) == 1
    assert findings[0]["data"]["display_name"] == "Alice Sec"


def test_custom_source_persistence_and_api_lifecycle(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store_file = tmp_path / "custom_sources.json"
    spec = CustomSourceSpec(
        id="unit_persist",
        name="Unit Persist Source",
        target_type=TargetType.username,
        url_template="https://example.org/u/{target}",
        match_mode="status_200",
    )
    save_custom_source(spec, store_file)
    loaded = list_custom_sources(store_file)
    assert len(loaded) == 1 and loaded[0].id == "custom.unit_persist"
    assert delete_custom_source("unit_persist", store_file) is True
    assert list_custom_sources(store_file) == []

    # Patch store path for API route test so we never touch repo root .opentrace_custom_sources.json
    monkeypatch.setattr("opentrace.core.custom_sources._DEFAULT_STORE_PATH", store_file)
    monkeypatch.setattr(
        "opentrace.api.routes.custom_sources.list_custom_sources",
        lambda: list_custom_sources(store_file),
    )
    monkeypatch.setattr(
        "opentrace.api.routes.custom_sources.save_custom_source",
        lambda s: save_custom_source(s, store_file),
    )
    monkeypatch.setattr(
        "opentrace.api.routes.custom_sources.delete_custom_source",
        lambda sid: delete_custom_source(sid, store_file),
    )

    client = TestClient(app)
    post_r = client.post(
        "/api/v1/custom-sources",
        json={
            "id": "api_demo",
            "name": "API Demo Source",
            "target_type": "username",
            "url_template": "https://api.example.org/v1/{target}",
            "match_mode": "status_200",
        },
    )
    assert post_r.status_code == 200
    assert post_r.json()["registered_in_engine"] is True
    assert get_default_registry().get("custom.api_demo") is not None

    list_r = client.get("/api/v1/custom-sources")
    assert list_r.status_code == 200
    assert list_r.json()["count"] == 1

    del_r = client.delete("/api/v1/custom-sources/custom.api_demo")
    assert del_r.status_code == 200
    assert get_default_registry().get("custom.api_demo") is None
