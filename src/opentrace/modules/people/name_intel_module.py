"""Dedicated Name Intelligence Module providing multilingual variant expansion and entity discovery."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from opentrace.api.schemas.common import (
    Confidence,
    FindingStatus,
    SourceStatus,
    TargetType,
    VerificationStatus,
)
from opentrace.core.evidence import compute_evidence_hash
from opentrace.modules.base import ModuleMetadata, OSINTModule
from opentrace.modules.people.name_engine import NameIntelligenceEngine, NameQueryContext


class NameIntelligenceModule(OSINTModule):
    """Orchestrates comprehensive multilingual name searches with transliteration and contextual dorks."""

    def __init__(self) -> None:
        self.engine = NameIntelligenceEngine()

    @property
    def metadata(self) -> ModuleMetadata:
        return ModuleMetadata(
            id="people.name_intelligence",
            name="Name Intelligence & Transliteration Engine",
            version="1.0.0",
            supported_targets=[TargetType.name],
            source_name="OpenTrace Name Intelligence",
            source_url="https://opentrace.local/engines/name",
            description="Generates Arabic-English transliterations, nicknames, and context-enriched OSINT search vectors.",
            category="people",
            access_type="local_analysis",
            is_free=True,
            requires_api_key=False,
            timeout=5.0,
        )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        inv_id = (context or {}).get("investigation_id", "")
        observed_at = datetime.now(UTC)

        query_ctx = NameQueryContext(
            full_name=target,
            country=(context or {}).get("country"),
            city=(context or {}).get("city"),
            organization=(context or {}).get("organization"),
            profession=(context or {}).get("profession"),
        )

        variants = self.engine.generate_variants(query_ctx)
        findings: list[dict[str, Any]] = []

        # Return a primary structured finding containing all derived variants and search vectors
        primary_variants_payload = [
            {
                "variant": v.variant_text,
                "method": v.method,
                "language": v.language,
                "confidence": v.confidence,
                "search_context": v.search_context,
            }
            for v in variants
        ]

        fid = str(uuid.uuid4())
        findings.append(
            {
                "id": fid,
                "investigation_id": inv_id,
                "module_id": self.metadata.id,
                "source_id": self.metadata.id,
                "source_name": self.metadata.source_name,
                "target_type": TargetType.name.value,
                "search_type": TargetType.name.value,
                "matched_identifier": target,
                "observed_at": observed_at,
                "source_url": "https://opentrace.local/name_variants",
                "limitations": [
                    "Generated variants represent candidate hypotheses, not confirmed aliases."
                ],
                "status": FindingStatus.found.value,
                "source_status": SourceStatus.succeeded.value,
                "verification_status": VerificationStatus.unverified.value,
                "title": f"Generated {len(variants)} Multilingual Search Vectors for '{target}'",
                "evidence": f"Produced {len(variants)} candidate transliterations and contextual search vectors.",
                "confidence": Confidence.high.value,
                "confidence_reasons": [
                    "Deterministic linguistic transliteration and orthographic normalization"
                ],
                "data": {
                    "original_input": target,
                    "total_variants": len(variants),
                    "variants": primary_variants_payload,
                },
                "evidence_hash": compute_evidence_hash(
                    "name_engine", 200, f"{target}:{len(variants)}"
                ),
            }
        )

        return findings
