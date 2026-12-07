"""Analytics API routes for Username Permutations and Linguistic Stylometry comparison."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter
from pydantic import BaseModel, Field

from opentrace.core.stylometry import compare_stylometry, generate_username_permutations

router = APIRouter(prefix="/analytics", tags=["analytics"])


class PermutationRequest(BaseModel):
    """Request to generate smart username variations."""

    username: str = Field(..., min_length=2, max_length=80)
    max_variants: int = Field(default=24, ge=1, le=50)


class StylometryCompareRequest(BaseModel):
    """Request to compare writing style between two bios or text samples."""

    text_a: str = Field(..., min_length=1, max_length=10000)
    text_b: str = Field(..., min_length=1, max_length=10000)
    label_a: str = Field(default="Account A", max_length=100)
    label_b: str = Field(default="Account B", max_length=100)


@router.post("/username-permutations")
async def create_username_permutations(payload: PermutationRequest) -> dict[str, Any]:
    """Generate ranked smart OSINT username variants."""
    variants = generate_username_permutations(
        payload.username,
        max_variants=payload.max_variants,
    )
    return {
        "base_username": payload.username.strip().lstrip("@"),
        "count": len(variants),
        "variants": variants,
    }


@router.post("/stylometry")
async def compare_texts_stylometry(payload: StylometryCompareRequest) -> dict[str, Any]:
    """Compare stylometric markers (emojis, word/sentence cadence, trigrams, vocabulary)."""
    return compare_stylometry(
        payload.text_a,
        payload.text_b,
        label_a=payload.label_a,
        label_b=payload.label_b,
    )
