"""Backward-compatible adapter output contract.

Transforms legacy existence-only results and enriched adapter results
into UnifiedProfile instances. Existing adapters continue working
unchanged through this compatibility layer.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from opentrace.core.unified_profile import (
    AdapterCapability,
    AttributeObservation,
    EntityType,
    ExtractionMethod,
    IntelligenceSource,
    UnifiedProfile,
    VerificationState,
    VisibilityClass,
)


class AdapterOutputContract:
    """Transforms legacy and enriched adapter results into UnifiedProfile instances."""

    @staticmethod
    def from_legacy_finding(finding: dict[str, Any]) -> UnifiedProfile | None:
        """Convert a legacy finding to a minimal UnifiedProfile.

        Only creates a profile for verified/candidate personal or social account findings.
        Returns None for infrastructure, syntax, domain, and not_found/error findings.
        """
        from opentrace.core.correlation import is_genuine_account_finding

        if not is_genuine_account_finding(finding):
            return None

        data = finding.get("data", {})
        if not isinstance(data, dict):
            data = {}
        module_id = str(finding.get("module_id", ""))
        source_name = str(finding.get("source_name", ""))
        source_url = str(finding.get("source_url", "") or "")
        now = datetime.now(UTC)

        # Determine entity type from target_type
        target_type = finding.get("target_type", "username")
        entity_map: dict[str, EntityType] = {
            "username": EntityType.social_account,
            "email": EntityType.email,
            "phone": EntityType.phone,
            "name": EntityType.person,
            "web": EntityType.website,
        }
        entity_type = entity_map.get(str(target_type), EntityType.social_account)

        # Determine platform from module_id
        platform = source_name or ""
        if "." in module_id:
            platform = module_id.split(".", 1)[1].replace("_", " ").title()

        profile_id = f"profile-{uuid.uuid4().hex[:12]}"

        username = data.get("username") or finding.get("matched_identifier")
        display_name = data.get("display_name") or data.get("name")
        profile_url_val = data.get("profile_url") or source_url or None
        avatar_url = data.get("avatar_url") or data.get("avatar")
        bio = data.get("bio") or data.get("description")
        location_val = data.get("location")
        website_val = data.get("blog") or data.get("website")

        observed_at_raw = finding.get("observed_at")
        observed_at: datetime
        if isinstance(observed_at_raw, str):
            try:
                observed_at = datetime.fromisoformat(observed_at_raw.replace("Z", "+00:00"))
            except (ValueError, TypeError):
                observed_at = now
        elif isinstance(observed_at_raw, datetime):
            observed_at = observed_at_raw
        else:
            observed_at = now

        observations: list[AttributeObservation] = []
        evidence_hash = str(finding.get("evidence_hash", "") or "")
        raw_confidence = str(finding.get("confidence", "medium"))

        def _add_obs(field: str, value: Any, confidence: str = "medium") -> None:
            if value is not None and str(value).strip():
                observations.append(
                    AttributeObservation(
                        observation_id=uuid.uuid4().hex[:8],
                        field_name=field,
                        value=str(value),
                        source_id=module_id,
                        source_platform=source_name,
                        source_url=source_url or None,
                        collected_at=observed_at,
                        extraction_method=ExtractionMethod.api_public,
                        confidence=confidence,
                        verification_status=VerificationState.observed,
                        visibility=VisibilityClass.public,
                        evidence_hash=evidence_hash or None,
                    )
                )

        _add_obs("username", username, raw_confidence)
        _add_obs("display_name", display_name, raw_confidence)
        _add_obs("biography", bio, raw_confidence)
        _add_obs("location", location_val, raw_confidence)
        _add_obs("website", website_val, raw_confidence)
        _add_obs("avatar_url", avatar_url, raw_confidence)

        # Build capabilities
        capabilities: list[AdapterCapability] = [AdapterCapability.account_discovery]
        if display_name or bio or location_val:
            capabilities.append(AdapterCapability.profile_extraction)
        if avatar_url:
            capabilities.append(AdapterCapability.profile_media)

        # Statistics
        stats: dict[str, Any] = {}
        for stat_key in ("followers", "following", "public_repos", "public_gists"):
            if stat_key in data:
                stats[stat_key] = data[stat_key]

        # Platform creation date
        created_at_raw = data.get("created_at")
        platform_created_at: datetime | None = None
        if created_at_raw is not None:
            if isinstance(created_at_raw, str):
                try:
                    platform_created_at = datetime.fromisoformat(
                        created_at_raw.replace("Z", "+00:00")
                    )
                    capabilities.append(AdapterCapability.account_creation_date)
                except (ValueError, TypeError):
                    pass
            elif isinstance(created_at_raw, datetime):
                platform_created_at = created_at_raw
                capabilities.append(AdapterCapability.account_creation_date)

        source = IntelligenceSource(
            source_id=module_id,
            source_platform=source_name,
            source_url=source_url or None,
            collected_at=observed_at,
            http_status=data.get("status_code"),
            adapter_id=module_id,
            artifact_hash=evidence_hash or None,
        )

        return UnifiedProfile(
            profile_id=profile_id,
            entity_type=entity_type,
            platform=platform or None,
            platform_account_id=str(data["id"]) if data.get("id") else None,
            username=str(username) if username else None,
            display_name=str(display_name) if display_name else None,
            profile_url=str(profile_url_val) if profile_url_val else None,
            avatar_url=str(avatar_url) if avatar_url else None,
            biography=str(bio) if bio else None,
            location=str(location_val) if location_val else None,
            website=str(website_val) if website_val else None,
            statistics=stats,
            first_observed_at=observed_at,
            last_observed_at=observed_at,
            platform_created_at=platform_created_at,
            collected_at=now,
            source_refs=[module_id],
            observations=observations,
            sources=[source],
            capabilities_declared=list(set(capabilities)),
        )

    @staticmethod
    def merge_profiles(existing: UnifiedProfile, new_obs: UnifiedProfile) -> UnifiedProfile:
        """Merge observations from new_obs into existing profile.

        Conflicting values are preserved, never silently overwritten.
        Duplicate observations (same field, value, source) are deduplicated.
        """
        merged_observations = list(existing.observations)
        existing_hashes = {(o.field_name, o.value, o.source_id) for o in existing.observations}

        for obs in new_obs.observations:
            key = (obs.field_name, obs.value, obs.source_id)
            if key not in existing_hashes:
                merged_observations.append(obs)
                existing_hashes.add(key)

        merged_sources = list(existing.sources)
        existing_source_ids = {s.source_id for s in existing.sources}
        for src in new_obs.sources:
            if src.source_id not in existing_source_ids:
                merged_sources.append(src)
                existing_source_ids.add(src.source_id)

        merged_capabilities = list(
            set(existing.capabilities_declared + new_obs.capabilities_declared)
        )
        merged_source_refs = list(set(existing.source_refs + new_obs.source_refs))

        # Determine earliest first_observed and latest last_observed
        first_obs = existing.first_observed_at
        if new_obs.first_observed_at:
            if first_obs is None or new_obs.first_observed_at < first_obs:
                first_obs = new_obs.first_observed_at

        last_obs = existing.last_observed_at
        if new_obs.last_observed_at:
            if last_obs is None or new_obs.last_observed_at > last_obs:
                last_obs = new_obs.last_observed_at

        merged_stats = {**existing.statistics, **new_obs.statistics}

        return existing.model_copy(
            update={
                "observations": merged_observations,
                "sources": merged_sources,
                "capabilities_declared": merged_capabilities,
                "source_refs": merged_source_refs,
                "first_observed_at": first_obs,
                "last_observed_at": last_obs,
                "statistics": merged_stats,
            }
        )
