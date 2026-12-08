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
        languages: list[ProfileAttributeSchema] = []
        countries: list[ProfileAttributeSchema] = []
        external_user_ids: list[ProfileAttributeSchema] = []
        geo_points: list[dict[str, Any]] = []
        seen_media_urls: set[str] = set()
        seen_updated_keys: set[tuple[str, str]] = set()
        seen_website_vals: set[str] = set()

        def _parse_ts(raw: Any) -> datetime | None:
            if not raw:
                return None
            try:
                if isinstance(raw, datetime):
                    return raw if raw.tzinfo else raw.replace(tzinfo=UTC)
                if isinstance(raw, (int, float)) and raw > 0:
                    return datetime.fromtimestamp(float(raw), tz=UTC)
                if isinstance(raw, str):
                    s = raw.strip()
                    if s.isdigit():
                        return datetime.fromtimestamp(float(s), tz=UTC)
                    dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
                    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)
            except Exception:
                return None
            return None

        def _emit_lifecycle_events(
            plat: str,
            uname: str | None,
            purl: str | None,
            ev_hash: Any,
            c_dt: datetime | None,
            u_dt: datetime | None,
        ) -> None:
            key = (plat.lower(), (uname or target_query).lower())
            if (
                u_dt is not None
                and key not in seen_updated_keys
                and (c_dt is None or abs((u_dt - c_dt).total_seconds()) > 60)
            ):
                seen_updated_keys.add(key)
                timeline.append(
                    PublicActivityEvent(
                        event_id=str(uuid.uuid4())[:8],
                        platform=plat,
                        event_type="profile_updated",
                        timestamp=u_dt,
                        timestamp_kind=TimestampKind.source_timestamp,
                        description=f"{plat} public profile last updated ({uname or target_query})",
                        source_url=purl,
                        evidence_hash=ev_hash,
                    )
                )

        primary_display_name: str | None = None
        canonical_avatar_url: str | None = None

        from opentrace.core.correlation import is_genuine_account_finding
        from opentrace.core.html_extractor import is_platform_boilerplate_bio

        for f in findings:
            if f.get("status") not in ("found", "info"):
                continue

            f_eval = dict(f)
            if not f_eval.get("target_type") and target_type:
                f_eval["target_type"] = (
                    target_type.value if hasattr(target_type, "value") else str(target_type)
                )
            is_account = is_genuine_account_finding(f_eval)
            platform = f.get("source_name", "Unknown Source")
            data = f.get("data", {})
            profile_url = data.get("profile_url") or f.get("profile_url") or f.get("source_url")
            username = data.get("username") or f.get("username") or f.get("matched_identifier")
            display_name = data.get("display_name") or f.get("display_name")
            if isinstance(display_name, str) and display_name.strip().lower() in (
                "undefined",
                "null",
                "none",
            ):
                display_name = None
            bio = data.get("bio") or data.get("aboutMe")
            if bio and is_platform_boilerplate_bio(str(bio), platform):
                bio = None
            avatar_url = data.get("avatar_url")
            location = data.get("location")
            website = data.get("website")
            ext_user_id = (
                str(data.get("account_id") or data.get("user_id") or data.get("id") or "").strip()
                or None
            )
            language_val = str(data.get("language") or "").strip() or None
            country_val = str(data.get("country") or "").strip() or None
            raw_bio_links = data.get("bio_links")
            bio_links_list: list[str] = (
                [str(u).strip() for u in raw_bio_links if isinstance(u, str) and u.strip()]
                if isinstance(raw_bio_links, list)
                else []
            )
            observed_at = f.get("observed_at") or datetime.now(UTC)

            if isinstance(observed_at, str):
                try:
                    observed_at = datetime.fromisoformat(observed_at)
                except Exception:
                    observed_at = datetime.now(UTC)

            # Parse platform created_at / updated_at timestamps (ISO string or UNIX epoch)
            user_prof_obj = (
                data.get("user_profile") if isinstance(data.get("user_profile"), dict) else {}
            )
            created_at_dt = _parse_ts(
                data.get("created_at") or data.get("created_utc") or user_prof_obj.get("created_at")
            )
            updated_at_dt = _parse_ts(
                data.get("updated_at")
                or data.get("last_activity_on")
                or data.get("last_seen")
                or user_prof_obj.get("updated_at")
            )

            # 1. Build Account Metadata (ONLY for genuine personal/social accounts)
            is_gitleak = (
                f.get("source_name") == "GitLeak" or f.get("module_id") == "username.gitleak"
            )
            if is_gitleak:
                if f.get("finding_type") == "public_commit_email_candidate":
                    # This is a discovered commit author email candidate, NOT an account.
                    # Ensure it is attached to the existing GitHub account's public_emails if present
                    gh_username = data.get("github_username") or target_query
                    gh_account = next(
                        (
                            a
                            for a in accounts
                            if a.platform == "GitHub"
                            and (not a.username or a.username.lower() == str(gh_username).lower())
                        ),
                        None,
                    )
                    if gh_account:
                        existing_emails = {
                            e.get("email")
                            for e in (gh_account.public_emails or [])
                            if isinstance(e, dict)
                        }
                        c_email = data.get("email") or f.get("matched_identifier")
                        if c_email and c_email not in existing_emails:
                            if gh_account.public_emails is None:
                                gh_account.public_emails = []
                            gh_account.public_emails.append(data)
                    continue

                # Merge GitLeak intelligence into GitHub account without creating duplicate accounts
                gh_username = data.get("username") or data.get("github_username") or target_query
                user_prof = data.get("user_profile") or {}
                gh_account = next(
                    (
                        a
                        for a in accounts
                        if a.platform == "GitHub"
                        and (not a.username or a.username.lower() == str(gh_username).lower())
                    ),
                    None,
                )
                if not gh_account:
                    gh_account = AccountMetadataSchema(
                        platform="GitHub",
                        account_id=str(user_prof.get("id") or ""),
                        username=gh_username,
                        display_name=display_name or user_prof.get("name") or gh_username,
                        profile_url=f"https://github.com/{gh_username}",
                        avatar_url=avatar_url or user_prof.get("avatar_url"),
                        bio=bio or user_prof.get("bio"),
                        location=location or user_prof.get("location"),
                        website=website or user_prof.get("blog"),
                        account_type=user_prof.get("type", "individual"),
                        followers_count=data.get("followers") or user_prof.get("followers"),
                        following_count=data.get("following") or user_prof.get("following"),
                        public_repos_count=data.get("public_repos")
                        or user_prof.get("public_repos"),
                        created_at=created_at_dt,
                        first_observed_at=observed_at,
                        verification_state="verified",
                    )
                    accounts.append(gh_account)
                if not gh_account.created_at and created_at_dt is not None:
                    gh_account.created_at = created_at_dt
                _emit_lifecycle_events(
                    "GitHub",
                    gh_username,
                    f"https://github.com/{gh_username}",
                    f.get("evidence_hash"),
                    created_at_dt or gh_account.created_at,
                    updated_at_dt,
                )

                # Enrich GitHub account with GitLeak data
                if not gh_account.bio and (bio or user_prof.get("bio")):
                    gh_account.bio = bio or user_prof.get("bio")
                if not gh_account.location and (location or user_prof.get("location")):
                    gh_account.location = location or user_prof.get("location")
                if not gh_account.website and (website or user_prof.get("blog")):
                    gh_account.website = website or user_prof.get("blog")
                if not gh_account.avatar_url and (avatar_url or user_prof.get("avatar_url")):
                    gh_account.avatar_url = avatar_url or user_prof.get("avatar_url")
                if gh_account.followers_count is None and (
                    data.get("followers") or user_prof.get("followers")
                ):
                    gh_account.followers_count = data.get("followers") or user_prof.get("followers")
                if gh_account.public_repos_count is None and (
                    data.get("public_repos") or user_prof.get("public_repos")
                ):
                    gh_account.public_repos_count = data.get("public_repos") or user_prof.get(
                        "public_repos"
                    )

                # Set Developer Activity
                gh_account.developer_activity = {
                    "activity_heatmap": data.get("activity_heatmap"),
                    "total_commits_processed": data.get("total_commits_processed", 0),
                    "emails_found": data.get("emails_found", 0),
                    "filtered_emails_count": data.get("filtered_emails_count", 0),
                    "estimated_timezone": data.get("estimated_timezone"),
                    "execution_time_ms": data.get("execution_time_ms", 0),
                    "provider": "GitLeak",
                }

                # Set Public Emails
                gh_account.public_emails = data.get("commit_emails", []) + data.get(
                    "filtered_out_emails", []
                )

                # Set Cryptographic Keys
                gh_account.cryptographic_keys = data.get("ssh_keys", []) + data.get("gpg_keys", [])

                # Set Repository & Commit Intel
                gh_account.repository_intel = {
                    "total_commits_processed": data.get("total_commits_processed", 0),
                    "emails_found": data.get("emails_found", 0),
                    "discovered_usernames": data.get("discovered_usernames", []),
                    "provider": "GitLeak",
                }

                # Timeline events for GitLeak activity
                tz_info = data.get("estimated_timezone")
                if tz_info and "peak_commit_hour_utc" in tz_info:
                    peak_h = tz_info["peak_commit_hour_utc"]
                    timeline.append(
                        PublicActivityEvent(
                            event_id=str(uuid.uuid4())[:8],
                            platform="GitLeak",
                            event_type="developer_activity",
                            timestamp=observed_at,
                            timestamp_kind=TimestampKind.data_collected,
                            description=f"Git commit activity analysis: peak commit time at {peak_h:02d}:00 UTC. {tz_info.get('summary', '')}",
                            source_url=f.get("source_url"),
                            evidence_hash=f.get("evidence_hash"),
                        )
                    )

                for sk in data.get("ssh_keys", []):
                    if sk.get("created_at"):
                        try:
                            sk_dt = datetime.fromisoformat(sk["created_at"].replace("Z", "+00:00"))
                            timeline.append(
                                PublicActivityEvent(
                                    event_id=str(uuid.uuid4())[:8],
                                    platform="GitHub",
                                    event_type="ssh_key_registered",
                                    timestamp=sk_dt,
                                    timestamp_kind=TimestampKind.source_timestamp,
                                    description=f"Public {sk.get('key_type', 'SSH')} key registered (Fingerprint: {sk.get('fingerprint_sha256', '')}).",
                                    source_url=f"https://github.com/{gh_username}.keys",
                                    evidence_hash=f.get("evidence_hash"),
                                )
                            )
                        except Exception:
                            pass

                # Set primary display name & avatar if not yet chosen
                if (
                    not primary_display_name
                    and gh_account.display_name
                    and gh_account.display_name != target_query
                ):
                    primary_display_name = gh_account.display_name
                if not canonical_avatar_url and gh_account.avatar_url:
                    canonical_avatar_url = gh_account.avatar_url

            elif is_account:
                # Check for existing account on same platform to merge without duplication
                existing_acc = next(
                    (
                        a
                        for a in accounts
                        if a.platform == platform
                        and (
                            not a.username or not username or a.username.lower() == username.lower()
                        )
                    ),
                    None,
                )
                if existing_acc:
                    if not existing_acc.display_name and display_name:
                        existing_acc.display_name = display_name
                    if not existing_acc.avatar_url and avatar_url:
                        existing_acc.avatar_url = avatar_url
                    if not existing_acc.bio and bio:
                        existing_acc.bio = bio
                    if not existing_acc.location and location:
                        existing_acc.location = location
                    if not existing_acc.website and website:
                        existing_acc.website = website
                    if not existing_acc.account_id and ext_user_id:
                        existing_acc.account_id = ext_user_id
                    if not existing_acc.language and language_val:
                        existing_acc.language = language_val
                    if not existing_acc.country and country_val:
                        existing_acc.country = country_val
                    if bio_links_list:
                        existing_set = {u.lower() for u in existing_acc.bio_links}
                        for bl in bio_links_list:
                            if bl.lower() not in existing_set:
                                existing_acc.bio_links.append(bl)
                                existing_set.add(bl.lower())
                    if not existing_acc.created_at and created_at_dt is not None:
                        existing_acc.created_at = created_at_dt
                    _emit_lifecycle_events(
                        platform,
                        username,
                        profile_url,
                        f.get("evidence_hash"),
                        created_at_dt,
                        updated_at_dt,
                    )
                else:
                    account = AccountMetadataSchema(
                        platform=platform,
                        account_id=ext_user_id or "",
                        username=username,
                        display_name=display_name,
                        profile_url=profile_url,
                        avatar_url=avatar_url,
                        bio=bio,
                        location=location or country_val,
                        website=website,
                        account_type=data.get("account_type", "individual"),
                        followers_count=data.get("followers") or data.get("followers_count"),
                        following_count=data.get("following") or data.get("following_count"),
                        public_repos_count=data.get("public_repos")
                        or data.get("public_repos_count"),
                        language=language_val,
                        country=country_val,
                        bio_links=bio_links_list,
                        created_at=created_at_dt,
                        first_observed_at=observed_at,
                    )
                    accounts.append(account)
                    _emit_lifecycle_events(
                        platform,
                        username,
                        profile_url,
                        f.get("evidence_hash"),
                        created_at_dt,
                        updated_at_dt,
                    )

                # Set primary display name & avatar if not yet chosen
                if not primary_display_name and display_name and display_name != target_query:
                    primary_display_name = display_name
                if not canonical_avatar_url and avatar_url:
                    canonical_avatar_url = avatar_url

            # 2. Extract Bio Attribute (ONLY from genuine accounts with real non-boilerplate bios)
            if is_account and bio:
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

            # 3. Extract Location Attribute (ONLY from genuine accounts)
            if is_account and location:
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

            # 4. Extract Website / Bio Links (ONLY from genuine accounts)
            if is_account:
                all_links = ([website] if website else []) + bio_links_list
                for link_val in all_links:
                    low_link = str(link_val).strip().lower()
                    if not low_link or low_link in seen_website_vals:
                        continue
                    seen_website_vals.add(low_link)
                    websites.append(
                        ProfileAttributeSchema(
                            field_name="bio_link" if link_val in bio_links_list else "website",
                            value=link_val,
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

            # 4b. Extract External User IDs, Languages, and Countries from Maigret/API accounts
            if is_account and ext_user_id:
                external_user_ids.append(
                    ProfileAttributeSchema(
                        field_name="user_id",
                        value=ext_user_id,
                        source_platform=platform,
                        source_url=profile_url,
                        collection_timestamp=observed_at,
                        extraction_method=ExtractionMethod.html_metadata,
                        confidence_score=0.9,
                        verification_status=AttributeStatus.observed,
                        visibility_classification=AttributeVisibility.public,
                        evidence_reference=f.get("evidence_hash"),
                    )
                )
            if is_account and language_val:
                languages.append(
                    ProfileAttributeSchema(
                        field_name="language",
                        value=language_val,
                        source_platform=platform,
                        source_url=profile_url,
                        collection_timestamp=observed_at,
                        extraction_method=ExtractionMethod.html_metadata,
                        confidence_score=0.85,
                        verification_status=AttributeStatus.observed,
                        visibility_classification=AttributeVisibility.public,
                        evidence_reference=f.get("evidence_hash"),
                    )
                )
            if is_account and country_val:
                countries.append(
                    ProfileAttributeSchema(
                        field_name="country",
                        value=country_val,
                        source_platform=platform,
                        source_url=profile_url,
                        collection_timestamp=observed_at,
                        extraction_method=ExtractionMethod.html_metadata,
                        confidence_score=0.85,
                        verification_status=AttributeStatus.observed,
                        visibility_classification=AttributeVisibility.public,
                        evidence_reference=f.get("evidence_hash"),
                    )
                )
                if not location:
                    pt_c = self.geoint.geocode_location(country_val, platform)
                    if pt_c:
                        geo_points.append(pt_c.to_dict())

            # 5. Extract Media Items (ONLY from genuine accounts)
            if is_account and avatar_url and avatar_url not in seen_media_urls:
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

            # 6. Build Timeline Events (ONLY real historical timestamps from the target's actual accounts)
            if is_account and created_at_dt:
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

            if is_account and updated_at_dt and (
                not created_at_dt or abs((updated_at_dt - created_at_dt).total_seconds()) > 3600
            ):
                timeline.append(
                    PublicActivityEvent(
                        event_id=str(uuid.uuid4())[:8],
                        platform=platform,
                        event_type="profile_updated",
                        timestamp=updated_at_dt,
                        timestamp_kind=TimestampKind.source_timestamp,
                        description=f"Public profile last updated on {platform} (@{username or target_query}).",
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

        from opentrace.core.behavioral_analytics import build_behavioral_analytics
        from opentrace.core.name_intel import disambiguate_person_findings
        from opentrace.core.opsec_advisor import build_opsec_assessment
        from opentrace.core.signal_synthesis import build_executive_synthesis
        from opentrace.core.stylometry import analyze_profile_stylometry
        from opentrace.core.username_intel import analyze_handle_age_and_squatting
        from opentrace.core.visual_osint import summarize_profile_visual_intel

        behavioral = build_behavioral_analytics(findings)
        stylometry = analyze_profile_stylometry(findings)
        visual_osint = summarize_profile_visual_intel(findings)
        handle_age = analyze_handle_age_and_squatting(findings)
        person_clusters = disambiguate_person_findings(findings)
        executive_synthesis = build_executive_synthesis(
            findings,
            target_query=target_query,
            target_type=target_type.value,
            handle_age_analysis=handle_age,
        )
        opsec_assessment = build_opsec_assessment(
            findings,
            target_query=target_query,
            target_type=target_type.value,
            stylometry_analysis=stylometry,
            behavioral_analytics=behavioral,
            visual_osint=visual_osint,
            handle_age_analysis=handle_age,
        )

        return UnifiedIntelligenceProfile(
            target_query=target_query,
            target_type=target_type,
            primary_display_name=primary_display_name or target_query,
            canonical_avatar_url=canonical_avatar_url,
            biographies=bios,
            locations=locations,
            websites_and_social=websites,
            languages=languages,
            countries=countries,
            external_user_ids=external_user_ids,
            professional_affiliations=[],
            account_statistics=stats,
            accounts=accounts,
            timeline=timeline,
            media=media,
            geo_points=geo_points,
            cross_platform_correlations=correlations,
            behavioral_analytics=behavioral,
            stylometry_analysis=stylometry,
            visual_osint=visual_osint,
            handle_age_analysis=handle_age,
            person_clusters=person_clusters,
            executive_synthesis=executive_synthesis,
            opsec_assessment=opsec_assessment,
            missing_or_restricted_fields=["phone_number", "private_email"]
            if target_type == TargetType.username
            else [],
        )
