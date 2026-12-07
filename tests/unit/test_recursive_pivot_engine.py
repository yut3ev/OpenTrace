"""End-to-end tests for the Multi-Hop Recursive Auto-Pivot Engine (Depth 1 -> 2 -> 3)."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import pytest

from opentrace.api.schemas.common import Confidence, FindingStatus, SourceStatus, TargetType
from opentrace.api.schemas.investigation import InvestigationRequest
from opentrace.core.orchestrator import InvestigationOrchestrator
from opentrace.core.pivot_engine import (
    build_pivot_trace_summary,
    extract_pivot_candidates,
    select_high_signal_pivot_modules,
)
from opentrace.modules.base import ModuleMetadata, OSINTModule
from opentrace.modules.registry import ModuleRegistry, get_default_registry


class _StubUsernameMod(OSINTModule):
    @property
    def metadata(self) -> ModuleMetadata:
        return ModuleMetadata(
            id="username.stub_pivot",
            name="Stub Username",
            version="1.0.0",
            supported_targets=[TargetType.username],
            source_name="StubGitHub",
            source_url="https://github.com",
            description="Stub username module",
            category="social",
            access_type="public_api",
            license="MIT",
        )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        if target.lower() == "alice_root":
            return [
                {
                    "id": "u-root-1",
                    "module_id": self.metadata.id,
                    "source_name": "StubGitHub",
                    "source_url": "https://github.com/alice_root",
                    "target_type": "username",
                    "matched_identifier": "alice_root",
                    "status": FindingStatus.found.value,
                    "source_status": SourceStatus.succeeded.value,
                    "title": "GitHub Profile",
                    "evidence": "Found commit email alice@acme-sec.io",
                    "observed_at": datetime.now(UTC).isoformat(),
                    "confidence": Confidence.high.value,
                    "data": {
                        "username": "alice_root",
                        "commit_emails": ["alice@acme-sec.io", "noreply@github.com"],
                        "website": "https://github.com/alice_root",
                    },
                }
            ]
        return [
            {
                "id": f"u-alt-{target}",
                "module_id": self.metadata.id,
                "source_name": "StubGitHub",
                "source_url": f"https://github.com/{target}",
                "target_type": "username",
                "matched_identifier": target,
                "status": FindingStatus.found.value,
                "source_status": SourceStatus.succeeded.value,
                "title": f"Alt Profile @{target}",
                "evidence": f"Resolved alt handle @{target}",
                "observed_at": datetime.now(UTC).isoformat(),
                "confidence": Confidence.high.value,
                "data": {"username": target},
            }
        ]


class _StubEmailMod(OSINTModule):
    @property
    def metadata(self) -> ModuleMetadata:
        return ModuleMetadata(
            id="email.stub_pivot",
            name="Stub Email",
            version="1.0.0",
            supported_targets=[TargetType.email],
            source_name="StubEmail",
            source_url="https://gravatar.com",
            description="Stub email module",
            category="email",
            access_type="public_api",
            license="MIT",
        )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        return [
            {
                "id": "em-1",
                "module_id": self.metadata.id,
                "source_name": "StubEmail",
                "source_url": "https://en.gravatar.com/alice",
                "target_type": "email",
                "matched_identifier": target,
                "status": FindingStatus.found.value,
                "source_status": SourceStatus.succeeded.value,
                "title": "Gravatar Profile",
                "evidence": "Found email profile",
                "observed_at": datetime.now(UTC).isoformat(),
                "confidence": Confidence.high.value,
                "data": {"email": target, "website": "https://acme-sec.io"},
            }
        ]


class _StubDomainMod(OSINTModule):
    @property
    def metadata(self) -> ModuleMetadata:
        return ModuleMetadata(
            id="web.stub_pivot",
            name="Stub Domain",
            version="1.0.0",
            supported_targets=[TargetType.web],
            source_name="StubDomain",
            source_url="https://acme-sec.io",
            description="Stub domain module",
            category="domain",
            access_type="public_web",
            license="MIT",
        )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        return [
            {
                "id": "dom-1",
                "module_id": self.metadata.id,
                "source_name": "StubDomain",
                "source_url": f"https://{target}",
                "target_type": "web",
                "matched_identifier": target,
                "status": FindingStatus.found.value,
                "source_status": SourceStatus.succeeded.value,
                "title": "Verified Identity Tags",
                "evidence": "Found phone +15557654321 on domain",
                "observed_at": datetime.now(UTC).isoformat(),
                "confidence": Confidence.high.value,
                "data": {"domain": target, "phones": ["+15557654321"]},
            }
        ]


class _StubPhoneMod(OSINTModule):
    @property
    def metadata(self) -> ModuleMetadata:
        return ModuleMetadata(
            id="phone.stub_pivot",
            name="Stub Phone",
            version="1.0.0",
            supported_targets=[TargetType.phone],
            source_name="StubPhone",
            source_url="https://t.me",
            description="Stub phone module",
            category="phone",
            access_type="public_web",
            license="MIT",
        )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        return [
            {
                "id": "ph-1",
                "module_id": self.metadata.id,
                "source_name": "StubPhone",
                "source_url": "https://t.me/+15557654321",
                "target_type": "phone",
                "matched_identifier": target,
                "status": FindingStatus.found.value,
                "source_status": SourceStatus.succeeded.value,
                "title": "Telegram Phone Link",
                "evidence": "Linked handle @alice_tg_alt",
                "observed_at": datetime.now(UTC).isoformat(),
                "confidence": Confidence.high.value,
                "data": {"phone": target, "telegram_username": "alice_tg_alt"},
            }
        ]


def test_extract_pivot_candidates_filters_noise_and_ranks_priority() -> None:
    findings = [
        {
            "id": "f1",
            "module_id": "username.github",
            "status": "found",
            "matched_identifier": "alice",
            "data": {
                "commit_emails": ["alice@acme-corp.io", "123+alice@users.noreply.github.com"],
                "website": "https://github.com/alice",
                "bio_links": ["https://alice.dev", "https://twitter.com/alice"],
                "phones": ["+201012345678"],
            },
        }
    ]
    cands = extract_pivot_candidates(findings, {("username", "alice")}, source_hop=0)
    vals = [(c.target_type.value, c.value) for c in cands]

    assert ("email", "alice@acme-corp.io") in vals
    assert ("web", "acme-corp.io") in vals
    assert ("web", "alice.dev") in vals
    assert ("phone", "+201012345678") in vals
    assert not any("noreply" in v for _, v in vals)
    assert not any("github.com" in v or "twitter.com" in v for _, v in vals)
    # Highest priority should be email (100)
    assert cands[0].target_type == TargetType.email

    # Curated high-signal selection on default registry stays bounded
    reg = get_default_registry()
    u_mods = select_high_signal_pivot_modules(reg, TargetType.username)
    assert 3 <= len(u_mods) <= 12
    e_mods = select_high_signal_pivot_modules(reg, TargetType.email)
    assert any(m.metadata.id == "email.registration_engine" for m in e_mods)

    summary = build_pivot_trace_summary(
        [{"hop": 1, "target_type": "email", "findings_discovered": 3}],
        max_depth=3,
        budget_per_hop=6,
    )
    assert summary["max_hop_reached"] == 1
    assert summary["total_pivot_findings"] == 3


@pytest.mark.asyncio
async def test_orchestrator_three_hop_recursive_chain() -> None:
    reg = ModuleRegistry()
    reg.register(_StubUsernameMod())
    reg.register(_StubEmailMod())
    reg.register(_StubDomainMod())
    reg.register(_StubPhoneMod())

    orch = InvestigationOrchestrator(registry=reg)
    req = InvestigationRequest(
        username="alice_root",
        enable_pivot=True,
        max_pivot_depth=3,
        max_pivot_budget=6,
        sherlock_enabled=False,
        maigret_enabled=False,
    )
    resp = await orch.run_investigation(req)
    assert resp.unified_profile is not None
    trace = resp.unified_profile.pivot_trace
    assert trace is not None
    assert trace["max_hop_reached"] == 3
    assert trace["total_pivoted_entities"] >= 4

    pivoted_vals = {(h["target_type"], h["target_value"]) for h in trace["hops"]}
    assert ("email", "alice@acme-sec.io") in pivoted_vals
    assert ("web", "acme-sec.io") in pivoted_vals
    assert ("phone", "+15557654321") in pivoted_vals
    assert ("username", "alice_tg_alt") in pivoted_vals
