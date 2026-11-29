"""Unit tests for Local AI Analyst (Ollama integration)."""

from __future__ import annotations

import httpx
import pytest
import respx

from opentrace.api.schemas.common import FindingStatus, TargetType
from opentrace.api.schemas.profile import AccountMetadataSchema, UnifiedIntelligenceProfile
from opentrace.core.ai_analyst import LocalAIAnalyst


def test_build_evidence_prompt() -> None:
    """Verify prompt formatting with profile and findings."""
    analyst = LocalAIAnalyst()
    profile = UnifiedIntelligenceProfile(
        target_query="analyst_target",
        target_type=TargetType.username,
        primary_display_name="Analyst Target",
        accounts=[
            AccountMetadataSchema(
                platform="GitHub",
                username="analyst_target",
                profile_url="https://github.com/analyst_target",
            )
        ],
    )
    findings = [
        {
            "source_name": "GitHub",
            "status": FindingStatus.found.value,
            "title": "Public profile found",
            "source_url": "https://github.com/analyst_target",
        }
    ]

    prompt = analyst.build_evidence_prompt("analyst_target", findings, profile)
    assert "analyst_target" in prompt
    assert "GitHub" in prompt
    assert "EXECUTIVE SUMMARY:" in prompt


def test_parse_llm_response() -> None:
    """Verify section parsing from raw LLM text."""
    analyst = LocalAIAnalyst()
    sample_output = """
    EXECUTIVE SUMMARY:
    Target possesses a confirmed digital footprint across GitHub and GitLab.
    
    KEY FINDINGS:
    - Active developer with multiple repositories
    - Declared location is Germany
    
    ANOMALIES / DISCREPANCIES:
    - Conflicting bio descriptions between platforms
    
    RECOMMENDED NEXT PIVOTS:
    - Search PGP keyservers for developer commits
    """

    res = analyst._parse_llm_response(sample_output)
    assert "confirmed digital footprint" in res.executive_summary
    assert len(res.key_findings) == 2
    assert len(res.identified_anomalies) == 1
    assert len(res.recommended_pivots) == 1
    assert "Search PGP keyservers" in res.recommended_pivots[0]


@pytest.mark.asyncio
async def test_offline_ollama_fallback() -> None:
    """Verify graceful fallback when Ollama is unreachable."""
    # Point to an inaccessible port
    analyst = LocalAIAnalyst(host="http://127.0.0.1:59999", timeout=0.5)
    findings = [{"source_name": "GitHub", "status": "found"}]

    res = await analyst.analyze_investigation("alice", findings)
    assert res.is_available is False
    assert "offline" in res.status_message.lower()
    assert "alice" in res.executive_summary
    assert len(res.recommended_pivots) >= 1


@pytest.mark.asyncio
async def test_mocked_ollama_success() -> None:
    """Verify successful response handling from local Ollama."""
    analyst = LocalAIAnalyst()
    mock_llm_text = """
    EXECUTIVE SUMMARY:
    Subject is a verified cybersecurity engineer.
    
    KEY FINDINGS:
    - Verified identity across 3 platforms
    
    RECOMMENDED NEXT PIVOTS:
    - Inspect domain infrastructure
    """

    async with respx.mock(base_url="http://127.0.0.1:11434") as respx_mock:
        respx_mock.post("/api/generate").mock(
            return_value=httpx.Response(200, json={"response": mock_llm_text})
        )
        res = await analyst.analyze_investigation("agent_x", [])

    assert res.is_available is True
    assert "cybersecurity engineer" in res.executive_summary
    assert "Verified identity" in res.key_findings[0]
