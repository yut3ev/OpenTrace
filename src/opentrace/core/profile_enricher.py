"""Profile enrichment engine aggregating multi-source findings into unified intelligence profiles."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from opentrace.api.schemas.common import (
    AttributeStatus,
    AttributeVisibility,
    ExtractionMethod,
    TargetType,
    TimestampKind,
)
from opentrace.api.schemas.profile import (
    AccountMetadataSchema,
    ProfileAttributeSchema,
    ProfileMediaItem,
    PublicActivityEvent,
    UnifiedIntelligenceProfile,
)
from opentrace.core.entity_resolution import EntityResolutionEngine, ResolutionMatchTier


class ProfileEnricher:
    """Consolidates raw OSINT findings into an evidence-backed UnifiedIntelligenceProfile."""

    def __init__(self) -> None:
        self.resolution_engine = EntityResolutionEngine()
        from opentrace.core.geoint import GeointEngine

        self.geoint = GeointEngine()

    def enrich(
        self,
        target_query: str,
        target_type: TargetType,
        findings: list[dict[str, Any]],
        context: dict[str, Any] | None = None,
    ) -> UnifiedIntelligenceProfile:
        accounts: list[AccountMetadataSchema] = []
        timeline: list[PublicActivityEvent] = []
        media: list[ProfileMediaItem] = []
        bios: list[ProfileAttributeSchema] = []
        locations: list[ProfileAttributeSchema] = []
        websites: list[ProfileAttributeSchema] = []
        geo_points: list[dict[str, Any]] = []
        seen_media_urls: set[str] = set()

        primary_display_name: str | None = None
        canonical_avatar_url: str | None = None

        for f in findings:
            if f.get("status") not in ("found", "info"):
                continue

            platform = f.get("source_name", "Unknown Source")
            data = f.get("data", {})
            profile_url = data.get("profile_url") or f.get("profile_url") or f.get("source_url")
            username = data.get("username") or f.get("username") or f.get("matched_identifier")
            display_name = data.get("display_name") or f.get("display_name")
            bio = data.get("bio") or data.get("aboutMe")
            avatar_url = data.get("avatar_url")
            location = data.get("location")
            website = data.get("website")
            observed_at = f.get("observed_at") or datetime.now(UTC)

            if isinstance(observed_at, str):
                try:
                    observed_at = datetime.fromisoformat(observed_at)
                except Exception:
                    observed_at = datetime.now(UTC)

            # Parse platform created_at timestamp
            created_at_dt: datetime | None = None
            raw_created = data.get("created_at")
            if raw_created:
                try:
                    if isinstance(raw_created, str):
                        created_at_dt = datetime.fromisoformat(raw_created.replace("Z", "+00:00"))
                    elif isinstance(raw_created, datetime):
                        created_at_dt = raw_created
                except Exception:
                    created_at_dt = None

            # 1. Build Account Metadata
            account = AccountMetadataSchema(
                platform=platform,
                account_id=str(data.get("account_id") or data.get("id") or ""),
                username=username,
                display_name=display_name,
                profile_url=profile_url,
                avatar_url=avatar_url,
                bio=bio,
                location=location,
                website=website,
                account_type=data.get("account_type", "individual"),
                followers_count=data.get("followers") or data.get("followers_count"),
                following_count=data.get("following") or data.get("following_count"),
                public_repos_count=data.get("public_repos") or data.get("public_repos_count"),
                created_at=created_at_dt,
                first_observed_at=observed_at,
            )
            accounts.append(account)

            # Set primary display name & avatar if not yet chosen
            if not primary_display_name and display_name and display_name != target_query:
                primary_display_name = display_name
            if not canonical_avatar_url and avatar_url:
                canonical_avatar_url = avatar_url

            # 2. Extract Bio Attribute
            if bio:
                bios.append(
                    ProfileAttributeSchema(
                        field_name="bio",
                        value=bio,
                        source_platform=platform,
                        source_url=profile_url,
                        collection_timestamp=observed_at,
                        source_timestamp=created_at_dt,
                        extraction_method=ExtractionMethod.official_api
                        if "api" in platform.lower()
                        else ExtractionMethod.opengraph,
                        confidence_score=0.9,
                        verification_status=AttributeStatus.observed,
                        visibility_classification=AttributeVisibility.public,
                        evidence_reference=f.get("evidence_hash"),
                    )
                )

            # 3. Extract Location Attribute
            if location:
                locations.append(
                    ProfileAttributeSchema(
                        field_name="location",
                        value=location,
                        source_platform=platform,
                        source_url=profile_url,
                        collection_timestamp=observed_at,
                        extraction_method=ExtractionMethod.declared,
                        confidence_score=0.85,
                        verification_status=AttributeStatus.observed,
                        visibility_classification=AttributeVisibility.public,
                        evidence_reference=f.get("evidence_hash"),
                    )
                )
                pt = self.geoint.geocode_location(location, platform)
                if pt:
                    geo_points.append(pt.to_dict())

            # 4. Extract Website / Social Links
            if website:
                websites.append(
                    ProfileAttributeSchema(
                        field_name="website",
                        value=website,
                        source_platform=platform,
                        source_url=profile_url,
                        collection_timestamp=observed_at,
                        extraction_method=ExtractionMethod.declared,
                        confidence_score=0.95,
                        verification_status=AttributeStatus.verified,
                        visibility_classification=AttributeVisibility.public,
                        evidence_reference=f.get("evidence_hash"),
                    )
                )

            # 5. Extract Media Items
            if avatar_url and avatar_url not in seen_media_urls:
                seen_media_urls.add(avatar_url)
                media.append(
                    ProfileMediaItem(
                        media_id=str(uuid.uuid4())[:8],
                        platform=platform,
                        media_type="avatar",
                        url=avatar_url,
                        content_hash=f.get("evidence_hash"),
                        observed_at=observed_at,
                    )
                )

            # 6. Build Timeline Events
            if created_at_dt:
                timeline.append(
                    PublicActivityEvent(
                        event_id=str(uuid.uuid4())[:8],
                        platform=platform,
                        event_type="account_created",
                        timestamp=created_at_dt,
                        timestamp_kind=TimestampKind.actual_creation,
                        description=f"Public account registered on {platform} as @{username or target_query}.",
                        source_url=profile_url,
                        evidence_hash=f.get("evidence_hash"),
                    )
                )

            # Add observation event
            timeline.append(
                PublicActivityEvent(
                    event_id=str(uuid.uuid4())[:8],
                    platform=platform,
                    event_type="first_observed",
                    timestamp=observed_at,
                    timestamp_kind=TimestampKind.first_observed,
                    description=f"Profile discovered on {platform} during investigation.",
                    source_url=profile_url,
                    evidence_hash=f.get("evidence_hash"),
                )
            )

        # Sort timeline chronologically (oldest to newest)
        timeline.sort(key=lambda ev: ev.timestamp)

        # Compute cross-platform correlations using EntityResolutionEngine
        correlations: list[dict[str, Any]] = []
        if len(accounts) > 1:
            ref = {
                "username": target_query,
                "name": primary_display_name,
                "country": (context or {}).get("country"),
            }
            for acc in accounts:
                cand = {
                    "username": acc.username,
                    "name": acc.display_name,
                    "location": acc.location,
                }
                expl = self.resolution_engine.evaluate_match(ref, cand)
                if expl.tier in (
                    ResolutionMatchTier.CONFIRMED_MATCH,
                    ResolutionMatchTier.STRONG_CANDIDATE,
                    ResolutionMatchTier.POSSIBLE_MATCH,
                ):
                    correlations.append(
                        {
                            "platform": acc.platform,
                            "tier": expl.tier.value,
                            "score": expl.score,
                            "justification": expl.justification,
                            "positive_factors": expl.positive_factors,
                        }
                    )

        # Calculate high-level account statistics
        stats: dict[str, Any] = {
            "total_accounts_found": len(accounts),
            "total_media_collected": len(media),
            "earliest_known_account_date": timeline[0].timestamp.isoformat()
            if timeline and any(e.timestamp_kind == TimestampKind.actual_creation for e in timeline)
            else None,
            "platforms": [a.platform for a in accounts],
        }

        return UnifiedIntelligenceProfile(
            target_query=target_query,
            target_type=target_type,
            primary_display_name=primary_display_name or target_query,
            canonical_avatar_url=canonical_avatar_url,
            biographies=bios,
            locations=locations,
            websites_and_social=websites,
            professional_affiliations=[],
            account_statistics=stats,
            accounts=accounts,
            timeline=timeline,
            media=media,
            geo_points=geo_points,
            cross_platform_correlations=correlations,
            missing_or_restricted_fields=["phone_number", "private_email"]
            if target_type == TargetType.username
            else [],
        )
