"""Unit tests for GEOINT Engine and coordinate resolution."""

from __future__ import annotations

from opentrace.core.geoint import GeointEngine


def test_geoint_geocode_location() -> None:
    """Verify offline geocoding for cities and countries."""
    engine = GeointEngine()

    # Exact city
    pt_cairo = engine.geocode_location("Cairo", source_platform="GitHub")
    assert pt_cairo is not None
    assert pt_cairo.country == "Egypt"
    assert round(pt_cairo.latitude, 2) == 30.04
    assert round(pt_cairo.longitude, 2) == 31.24

    # Token match in complex string "Berlin, Germany (Remote)"
    pt_berlin = engine.geocode_location("Berlin, Germany", source_platform="GitLab")
    assert pt_berlin is not None
    assert pt_berlin.city == "Berlin"
    assert pt_berlin.country == "Germany"

    # Unknown returns None safely
    assert engine.geocode_location("Outer Space, Sector 7") is None


def test_geoint_spatial_contradiction_detection() -> None:
    """Verify detection of distant conflicting locations."""
    engine = GeointEngine()
    pt_tokyo = engine.geocode_location("Tokyo", source_platform="Platform A")
    pt_cairo = engine.geocode_location("Cairo", source_platform="Platform B")

    assert pt_tokyo is not None and pt_cairo is not None

    distance = engine.calculate_distance_km(pt_tokyo, pt_cairo)
    assert distance > 9000.0  # Tokyo to Cairo is ~9500 km

    contradictions = engine.detect_spatial_contradictions([pt_tokyo, pt_cairo], threshold_km=4000.0)
    assert len(contradictions) == 1
    assert "Geographic discrepancy" in contradictions[0]
    assert "Platform A" in contradictions[0]
    assert "Platform B" in contradictions[0]
