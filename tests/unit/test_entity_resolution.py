"""Unit tests for Entity Resolution and False-Positive Reduction Engine."""

from __future__ import annotations

from opentrace.core.entity_resolution import (
    EntityResolutionEngine,
    ResolutionMatchTier,
)


def test_confirmed_match_multi_factor() -> None:
    """Verify that multiple corroborating factors yield CONFIRMED_MATCH."""
    engine = EntityResolutionEngine()
    ref = {
        "username": "alice_dev",
        "name": "Alice Smith",
        "email": "alice@example.com",
        "country": "Germany",
        "organization": "CERN",
    }
    cand = {
        "username": "alice_dev",
        "name": "Alice Smith",
        "email": "alice@example.com",
        "country": "Germany",
        "organization": "CERN Laboratory",
    }
    explanation = engine.evaluate_match(ref, cand)

    assert explanation.tier == ResolutionMatchTier.CONFIRMED_MATCH
    assert explanation.score >= 80.0
    assert not explanation.contradictions
    assert len(explanation.positive_factors) >= 4


def test_contradicted_match_location_conflict() -> None:
    """Verify that conflicting locations trigger penalties and contradiction tiers."""
    engine = EntityResolutionEngine()
    ref = {
        "username": "johndoe",
        "name": "John Doe",
        "country": "Egypt",
    }
    cand = {
        "username": "johndoe",
        "name": "John Doe",
        "country": "Japan",
    }
    explanation = engine.evaluate_match(ref, cand)

    assert any("Conflicting declared locations" in c for c in explanation.contradictions)
    assert explanation.score <= 35.0


def test_insufficient_evidence_tier() -> None:
    """Verify that minimal or non-matching inputs result in INSUFFICIENT_EVIDENCE."""
    engine = EntityResolutionEngine()
    ref = {"username": "target_agent"}
    cand = {"username": "completely_unrelated_handle_123"}
    explanation = engine.evaluate_match(ref, cand)

    assert explanation.tier == ResolutionMatchTier.INSUFFICIENT_EVIDENCE
    assert explanation.score <= 10.0


def test_strong_candidate_partial_factors() -> None:
    """Verify that high username and real name similarity produces STRONG_CANDIDATE."""
    engine = EntityResolutionEngine()
    ref = {
        "username": "sarah_connor",
        "name": "Sarah Connor",
        "organization": "Cyberdyne",
    }
    cand = {
        "username": "sarah_connor",
        "name": "Sarah Connor",
        "organization": "Cyberdyne Systems",
    }
    explanation = engine.evaluate_match(ref, cand)

    assert explanation.tier in (
        ResolutionMatchTier.STRONG_CANDIDATE,
        ResolutionMatchTier.CONFIRMED_MATCH,
    )
    assert explanation.score >= 60.0
