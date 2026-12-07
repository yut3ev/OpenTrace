"""Unit tests for Username Permutator, Linguistic Stylometry, and Phone Messaging / Caller ID Bridge."""

from __future__ import annotations

import httpx
import pytest
from fastapi.testclient import TestClient

from opentrace.api.app import app
from opentrace.core.correlation import build_edges, extract_entities
from opentrace.core.stylometry import (
    analyze_profile_stylometry,
    compare_stylometry,
    extract_style_fingerprint,
    generate_username_permutations,
)
from opentrace.modules.phone.messaging_bridge import PhoneMessagingCallerIdModule
from opentrace.modules.registry import get_default_registry
from opentrace.modules.usernames.permutator import UsernamePermutationModule


def test_generate_username_permutations_strategies_and_dedup() -> None:
    variants = generate_username_permutations("@alice_dev", max_variants=24)
    names = [v["username"] for v in variants]
    strategies = {v["strategy"] for v in variants}

    assert "alice_dev" not in names  # base username excluded
    assert len(names) == len(set(names))
    assert len(names) <= 24
    assert any("suffix" in s or "prefix" in s or "separator" in s for s in strategies)
    assert "thealice_dev" in names or "alice_dev_official" in names or "alice.dev" in names

    plain = generate_username_permutations("johndoe", max_variants=24)
    plain_names = [v["username"] for v in plain]
    assert "johndoe_dev" in plain_names
    assert "johndoe.official" in plain_names
    assert "thejohndoe" in plain_names
    assert "johndoe99" in plain_names


def test_stylometry_fingerprint_and_comparison() -> None:
    fp = extract_style_fingerprint(
        "Building open-source OSINT tools & Rust backends! 🚀🔥 Always shipping fast code."
    )
    assert fp["word_count"] >= 10
    assert fp["emoji_count"] == 2
    assert fp["emoji_ratio"] > 0.0
    assert fp["avg_word_length"] > 0.0
    assert fp["avg_sentence_length"] > 0.0
    assert 0.0 < fp["vocabulary_richness_ttr"] <= 1.0

    # Similar writing style
    sim_high = compare_stylometry(
        "Building open-source OSINT tools & Rust backends! 🚀🔥 Always shipping fast code.",
        "Shipping open-source OSINT tools & Rust services! 🚀🔥 Love writing fast code.",
        label_a="GitHub",
        label_b="GitLab",
    )
    assert sim_high["sufficient_text"] is True
    assert sim_high["composite_similarity"] >= 0.45
    assert sim_high["verdict"] in {"Strong stylistic match", "Moderate stylistic similarity"}

    # Distinct writing style
    sim_low = compare_stylometry(
        "Building open-source OSINT tools & Rust backends! 🚀🔥 Always shipping fast code.",
        "Pastry chef in Paris; sourdough experiments, butter croissants, café au lait.",
        label_a="GitHub",
        label_b="Instagram",
    )
    assert sim_low["sufficient_text"] is True
    assert sim_low["composite_similarity"] < sim_high["composite_similarity"]

    # Insufficient text guard
    short = compare_stylometry("hi", "hello there friend")
    assert short["sufficient_text"] is False


def test_analyze_profile_stylometry_aggregates_findings() -> None:
    findings = [
        {
            "id": "f1",
            "source_name": "GitHub",
            "status": "found",
            "data": {
                "bio": "Security researcher & Python/Rust builder. Love OSINT automation! 🔐🚀"
            },
        },
        {
            "id": "f2",
            "source_name": "Dev.to",
            "status": "found",
            "data": {
                "bio": "Security researcher writing Python & Rust OSINT automation tools! 🔐🚀"
            },
        },
    ]
    report = analyze_profile_stylometry(findings)
    assert report["platforms_analyzed"] == 2
    assert len(report["pairwise_comparisons"]) == 1
    assert report["pairwise_comparisons"][0]["composite_similarity"] > 0.45


@pytest.mark.asyncio
async def test_username_permutation_module_gated_and_mocked(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def _noop_validate(_url: str) -> None:
        return None

    monkeypatch.setattr(
        "opentrace.modules.usernames.permutator.validate_safe_url_async",
        _noop_validate,
    )

    mod = UsernamePermutationModule()
    # Disabled by default
    disabled_res = await mod.run("johndoe", {"enable_username_permutations": False})
    assert disabled_res == []

    def _handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "api.github.com/users/johndoe_dev" in url:
            return httpx.Response(
                200,
                json={
                    "login": "johndoe_dev",
                    "name": "John Doe",
                    "bio": "Security developer",
                    "avatar_url": "https://avatars.example/jd.png",
                },
            )
        if "dev.to/api/users/by_username" in url and "johndoe.official" in url:
            return httpx.Response(
                200,
                json={
                    "username": "johndoe.official",
                    "name": "John Official",
                    "summary": "Developer notes",
                },
            )
        return httpx.Response(404, json={"message": "Not Found"})

    transport = httpx.MockTransport(_handler)
    findings = await mod.run(
        "johndoe",
        {
            "enable_username_permutations": True,
            "permutation_limit": 4,
            "permutator_transport": transport,
        },
    )
    matched = {f["matched_identifier"] for f in findings}
    assert "johndoe_dev" in matched
    assert "johndoe.official" in matched
    assert all(f["verification_status"] == "candidate" for f in findings)


@pytest.mark.asyncio
async def test_phone_messaging_bridge_and_graph_correlation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def _noop_validate(_url: str) -> None:
        return None

    monkeypatch.setattr(
        "opentrace.modules.phone.messaging_bridge.validate_safe_url_async",
        _noop_validate,
    )
    monkeypatch.setenv("NUMVERIFY_API_KEY", "test-nv-key")
    monkeypatch.setenv("TRUECALLER_API_KEY", "test-tc-key")
    monkeypatch.delenv("ABSTRACT_PHONE_API_KEY", raising=False)

    def _handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "wa.me/15551234567" in url:
            return httpx.Response(
                200,
                text='<html><head><meta property="og:title" content="Acme Support"></head></html>',
            )
        if "t.me/+15551234567" in url:
            return httpx.Response(
                200,
                text='<div class="tgme_page_title">Acme Support Desk</div><div class="tgme_page_extra">@acme_support</div>',
            )
        if "apilayer.net/api/validate" in url:
            return httpx.Response(
                200,
                json={
                    "valid": True,
                    "carrier": "Verizon Wireless",
                    "line_type": "mobile",
                    "country_name": "United States",
                    "location": "New York",
                },
            )
        if "truecaller.com" in url:
            return httpx.Response(
                200,
                json={"data": [{"name": "Jane Doe", "score": 0.94}]},
            )
        return httpx.Response(404)

    mod = PhoneMessagingCallerIdModule()
    findings = await mod.run(
        "+1 (555) 123-4567",
        {
            "investigation_id": "inv-phone-1",
            "phone_bridge_transport": httpx.MockTransport(_handler),
        },
    )
    assert len(findings) == 1
    f = findings[0]
    assert f["status"] == "found"
    assert f["data"]["byok_caller_id_configured"] is True
    assert "acme_support" in f["data"]["discovered_handles"]
    assert f["data"]["messaging_apps"]["signal"]["url"] == "https://signal.me/#p/+15551234567"
    assert f["data"]["caller_id"]["numverify"]["carrier"] == "Verizon Wireless"

    # Graph extraction & edge building
    entities = extract_entities(findings)
    edges = build_edges(entities, findings)
    edge_rels = {e.relation for e in edges}
    assert "linked_messaging_account" in edge_rels
    assert "caller_id_registered_name" in edge_rels


def test_registry_and_analytics_api_endpoints() -> None:
    registry = get_default_registry()
    assert registry.get("username.permutator") is not None
    assert registry.get("phone.messaging_caller_id") is not None

    client = TestClient(app)
    perm_resp = client.post(
        "/api/v1/analytics/username-permutations",
        json={"username": "coder", "max_variants": 10},
    )
    assert perm_resp.status_code == 200
    perm_data = perm_resp.json()
    assert perm_data["base_username"] == "coder"
    assert perm_data["count"] == len(perm_data["variants"]) > 0

    sty_resp = client.post(
        "/api/v1/analytics/stylometry",
        json={
            "text_a": "Writing clean Python APIs and security scanners every day!",
            "text_b": "Building clean Python APIs and security tools every single day!",
            "label_a": "A",
            "label_b": "B",
        },
    )
    assert sty_resp.status_code == 200
    sty_data = sty_resp.json()
    assert sty_data["sufficient_text"] is True
    assert 0.0 <= sty_data["composite_similarity"] <= 1.0
