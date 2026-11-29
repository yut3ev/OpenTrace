"""Identity Resolution and False-Positive Reduction Engine.

Evaluates cross-source candidate observations against reference targets using
explainable multi-factor scoring and conservative match tier classifications.
"""

from __future__ import annotations

import difflib
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


class ResolutionMatchTier(StrEnum):
    """Categorical classification of cross-source identity matching."""

    CONFIRMED_MATCH = "confirmed_match"
    STRONG_CANDIDATE = "strong_candidate"
    POSSIBLE_MATCH = "possible_match"
    WEAK_MATCH = "weak_match"
    CONTRADICTED_MATCH = "contradicted_match"
    INSUFFICIENT_EVIDENCE = "insufficient_evidence"


@dataclass
class ResolutionExplanation:
    """Detailed score breakdown and explainable provenance for identity resolution."""

    score: float  # 0.0 to 100.0
    tier: ResolutionMatchTier
    positive_factors: list[str] = field(default_factory=list)
    negative_factors: list[str] = field(default_factory=list)
    contradictions: list[str] = field(default_factory=list)
    justification: str = ""


class EntityResolutionEngine:
    """Conservative, explainable identity resolution and false-positive filter."""

    def __init__(self) -> None:
        pass

    def evaluate_match(
        self,
        reference_profile: dict[str, Any],
        candidate_observation: dict[str, Any],
    ) -> ResolutionExplanation:
        """Compare a candidate observation against known reference attributes."""
        score = 0.0
        positives: list[str] = []
        negatives: list[str] = []
        contradictions: list[str] = []

        ref_username = (reference_profile.get("username") or "").strip().lower()
        cand_username = (
            (
                candidate_observation.get("username")
                or candidate_observation.get("matched_identifier")
                or ""
            )
            .strip()
            .lower()
        )

        ref_name = (reference_profile.get("name") or "").strip().lower()
        cand_name = (
            (candidate_observation.get("display_name") or candidate_observation.get("name") or "")
            .strip()
            .lower()
        )

        ref_email = (reference_profile.get("email") or "").strip().lower()
        cand_email = (candidate_observation.get("email") or "").strip().lower()

        ref_country = (reference_profile.get("country") or "").strip().lower()
        cand_country = (
            (candidate_observation.get("country") or candidate_observation.get("location") or "")
            .strip()
            .lower()
        )

        ref_org = (reference_profile.get("organization") or "").strip().lower()
        cand_org = (
            (
                candidate_observation.get("organization")
                or candidate_observation.get("company")
                or candidate_observation.get("bio")
                or ""
            )
            .strip()
            .lower()
        )

        # 1. Cryptographic / Direct Unique Identifiers
        if ref_email and cand_email:
            if ref_email == cand_email:
                score += 50.0
                positives.append(f"Direct shared verified email address: {ref_email}")
            else:
                contradictions.append(f"Conflicting email addresses: {ref_email} vs {cand_email}")

        # 2. Exact or High-Similarity Username
        if ref_username and cand_username:
            if ref_username == cand_username:
                score += 30.0
                positives.append(f"Exact matching username handle: '{ref_username}'")
            else:
                sim = difflib.SequenceMatcher(None, ref_username, cand_username).ratio()
                if sim > 0.8:
                    score += 15.0
                    positives.append(
                        f"High username character similarity ({sim:.0%}): '{ref_username}' ~ '{cand_username}'"
                    )
                elif sim < 0.4:
                    negatives.append(f"Low username handle similarity ({sim:.0%})")

        # 3. Real Name / Display Name Alignment
        if ref_name and cand_name:
            if ref_name == cand_name:
                score += 25.0
                positives.append(f"Exact matching full name: '{ref_name}'")
            else:
                name_sim = difflib.SequenceMatcher(None, ref_name, cand_name).ratio()
                if name_sim > 0.85:
                    score += 15.0
                    positives.append(
                        f"Strong name spelling similarity ({name_sim:.0%}): '{ref_name}' ~ '{cand_name}'"
                    )
                elif name_sim < 0.35:
                    negatives.append(f"Dissimilar display names: '{ref_name}' vs '{cand_name}'")

        # 4. Organization & Affiliation Alignment
        if ref_org and cand_org:
            if ref_org in cand_org or cand_org in ref_org:
                score += 20.0
                positives.append(f"Shared professional organization reference: '{ref_org}'")
            else:
                negatives.append(
                    f"Non-matching organization references: '{ref_org}' vs '{cand_org}'"
                )

        # 5. Geographic Alignment & Contradiction Check
        if ref_country and cand_country:
            if ref_country in cand_country or cand_country in ref_country:
                score += 15.0
                positives.append(f"Matching geographical location: '{ref_country}'")
            else:
                # Contradictory geographic location (e.g. explicitly Japan vs Egypt)
                contradictions.append(
                    f"Conflicting declared locations: '{ref_country}' vs '{cand_country}'"
                )
                score = max(0.0, score - 25.0)

        # Classify Match Tier
        bounded_score = min(100.0, max(0.0, score))

        if contradictions and bounded_score < 40.0:
            tier = ResolutionMatchTier.CONTRADICTED_MATCH
            justification = f"Contradictory evidence observed ({', '.join(contradictions)}). Identity link rejected."
        elif bounded_score >= 80.0 and not contradictions:
            tier = ResolutionMatchTier.CONFIRMED_MATCH
            justification = "Multiple independent corroborating identity vectors verified without contradictions."
        elif bounded_score >= 60.0:
            tier = ResolutionMatchTier.STRONG_CANDIDATE
            justification = (
                "Strong identifier and profile alignment observed with high probability."
            )
        elif bounded_score >= 35.0:
            tier = ResolutionMatchTier.POSSIBLE_MATCH
            justification = "Partial match observed (shared name or handle), requiring further analyst verification."
        elif bounded_score > 10.0:
            tier = ResolutionMatchTier.WEAK_MATCH
            justification = "Weak correlation signal; high probability of coincidental collision."
        else:
            tier = ResolutionMatchTier.INSUFFICIENT_EVIDENCE
            justification = "Insufficient corroborating data to establish relationship."

        return ResolutionExplanation(
            score=bounded_score,
            tier=tier,
            positive_factors=positives,
            negative_factors=negatives,
            contradictions=contradictions,
            justification=justification,
        )
