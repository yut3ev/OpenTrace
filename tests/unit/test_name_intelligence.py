"""Unit tests for Multilingual Name Intelligence and Transliteration Engine."""

from __future__ import annotations

import pytest

from opentrace.modules.people.name_engine import (
    NameIntelligenceEngine,
    NameQueryContext,
    is_arabic,
    normalize_arabic,
)
from opentrace.modules.people.name_intel_module import NameIntelligenceModule


def test_arabic_detection_and_normalization() -> None:
    """Verify Arabic script detection and orthographic normalization."""
    assert is_arabic("محمد أحمد") is True
    assert is_arabic("Mohamed Ahmed") is False
    assert is_arabic("John Doe") is False

    # Orthographic variants
    assert normalize_arabic("أحمد") == "احمد"
    assert normalize_arabic("إبراهيم") == "ابراهيم"
    assert normalize_arabic("فاطمة") == "فاطمه"
    assert normalize_arabic("مُحَمَّد") == "محمد"  # Strips tashkeel


def test_arabic_name_transliteration_generation() -> None:
    """Verify that Arabic names generate expected English transliteration variants."""
    engine = NameIntelligenceEngine()
    ctx = NameQueryContext(full_name="محمد علي")
    variants = engine.generate_variants(ctx)

    variant_texts = {v.variant_text.lower() for v in variants}
    assert "محمد علي" in variant_texts
    # Check English transliterations
    assert any("mohamed" in t or "mohammed" in t or "muhammad" in t for t in variant_texts)
    assert any("ali" in t or "aly" in t for t in variant_texts)


def test_theophoric_compound_name_expansion() -> None:
    """Verify that compound names like عبد الله generate Abdullah / Abdallah."""
    engine = NameIntelligenceEngine()
    ctx = NameQueryContext(full_name="عبد الله")
    variants = engine.generate_variants(ctx)

    variant_texts = {v.variant_text.lower() for v in variants}
    assert any("abdullah" in t or "abdallah" in t or "abd allah" in t for t in variant_texts)


def test_english_nickname_expansion() -> None:
    """Verify that English names generate known aliases and nicknames."""
    engine = NameIntelligenceEngine()
    ctx = NameQueryContext(full_name="William Gates")
    variants = engine.generate_variants(ctx)

    variant_texts = {v.variant_text.lower() for v in variants}
    assert "william gates" in variant_texts
    assert "bill gates" in variant_texts
    assert "will gates" in variant_texts


def test_contextual_enrichment_generation() -> None:
    """Verify that organization, country, and profession enrich candidate search dorks."""
    engine = NameIntelligenceEngine()
    ctx = NameQueryContext(
        full_name="Linus Torvalds",
        organization="Linux Foundation",
        country="Finland",
        profession="Software Engineer",
    )
    variants = engine.generate_variants(ctx)

    variant_texts = {v.variant_text for v in variants}
    assert any('"Linus Torvalds" "Linux Foundation"' in t for t in variant_texts)
    assert any('"Linus Torvalds" "Finland"' in t for t in variant_texts)
    assert any('"Linus Torvalds" "Software Engineer"' in t for t in variant_texts)


@pytest.mark.asyncio
async def test_name_intelligence_module_execution() -> None:
    """Verify that NameIntelligenceModule produces structured candidate findings."""
    module = NameIntelligenceModule()
    findings = await module.run("طارق نور", context={"investigation_id": "inv-name-test"})

    assert len(findings) == 1
    f = findings[0]
    assert f["status"] == "found"
    assert f["source_status"] == "succeeded"
    assert "variants" in f["data"]
    assert f["data"]["total_variants"] > 0
    assert "evidence_hash" in f
