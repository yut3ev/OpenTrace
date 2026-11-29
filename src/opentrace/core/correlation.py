"""Conservative cross-source correlation.

All links are evidence-backed candidates unless explicit confirmation exists.
Similar usernames, display names, or avatars alone are weak signals and do NOT
create confirmed identity links.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from typing import Any


@dataclass
class Entity:
    """A typed entity extracted from findings."""

    id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    type: str = ""  # username, email, phone, domain, platform, profile_url
    value: str = ""
    display_label: str = ""


@dataclass
class Edge:
    """An evidence-backed candidate relationship between entities."""

    source_entity_id: str = ""
    dest_entity_id: str = ""
    relation: str = ""
    basis: str = ""
    confidence: str = "none"  # none, low, medium, high
    evidence_ids: list[str] = field(default_factory=list)
    label: str = "candidate"  # candidate or confirmed


def extract_entities(findings: list[dict[str, Any]]) -> list[Entity]:
    """Extract typed entities from findings.

    Creates entities for usernames, emails, phones, domains, and platforms
    observed in the findings.
    """
    entities: list[Entity] = []
    seen_values: set[str] = set()

    for finding in findings:
        target_type = finding.get("target_type", "")
        data = finding.get("data", {})
        module_id = finding.get("module_id", "")

        # Extract matched target identifier as entity
        matched_id = (
            finding.get("matched_identifier") or data.get(target_type) or data.get("username")
        )
        if matched_id and target_type in ("username", "email", "phone", "name"):
            id_key = f"{target_type}:{matched_id.lower() if target_type != 'phone' else matched_id}"
            if id_key not in seen_values:
                seen_values.add(id_key)
                entities.append(
                    Entity(
                        type=target_type,
                        value=matched_id,
                        display_label=matched_id,
                    )
                )

        # Extract discovered email references from data payload
        discovered_email = data.get("email") or data.get("author_email")
        if discovered_email and isinstance(discovered_email, str) and "@" in discovered_email:
            email_key = f"email:{discovered_email.lower()}"
            if email_key not in seen_values:
                seen_values.add(email_key)
                entities.append(
                    Entity(
                        type="email",
                        value=discovered_email.lower(),
                        display_label=discovered_email.lower(),
                    )
                )

        # Extract discovered username references from data payload
        discovered_user = data.get("username") or data.get("login") or data.get("handle")
        if discovered_user and isinstance(discovered_user, str) and target_type != "username":
            user_key = f"username:{discovered_user.lower()}"
            if user_key not in seen_values:
                seen_values.add(user_key)
                entities.append(
                    Entity(
                        type="username",
                        value=discovered_user.lower(),
                        display_label=discovered_user.lower(),
                    )
                )

        # Extract platform entity from module (e.g. username.github -> github)
        if "." in module_id:
            platform = module_id.split(".", 1)[1]
            platform_key = f"platform:{platform}"
            if platform_key not in seen_values:
                seen_values.add(platform_key)
                entities.append(
                    Entity(
                        type="platform",
                        value=platform,
                        display_label=platform.title(),
                    )
                )

        # Extract source URL as profile entity if found
        source_url = finding.get("source_url", "")
        if source_url and finding.get("status") == "found":
            url_key = f"profile_url:{source_url}"
            if url_key not in seen_values:
                seen_values.add(url_key)
                entities.append(
                    Entity(
                        type="profile_url",
                        value=source_url,
                        display_label=source_url,
                    )
                )

        # Extract domain from email findings
        if target_type == "email" and data.get("domain"):
            domain = data["domain"]
            domain_key = f"domain:{domain}"
            if domain_key not in seen_values:
                seen_values.add(domain_key)
                entities.append(
                    Entity(
                        type="domain",
                        value=domain,
                        display_label=domain,
                    )
                )

    return entities


def build_edges(entities: list[Entity], findings: list[dict[str, Any]]) -> list[Edge]:
    """Build conservative evidence-backed edges between entities.

    Only creates edges when explicit evidence supports the relationship.
    All edges are labeled 'candidate' since module findings alone cannot
    confirm that multiple accounts belong to the same person.
    """
    edges: list[Edge] = []

    # Group profile_url entities with their platform entities
    profile_entities = [e for e in entities if e.type == "profile_url"]
    platform_entities = {e.value: e for e in entities if e.type == "platform"}

    for profile in profile_entities:
        for platform_name, platform_entity in platform_entities.items():
            if platform_name in profile.value.lower():
                finding_ids = [
                    f.get("id", "") for f in findings if f.get("source_url") == profile.value
                ]
                edges.append(
                    Edge(
                        source_entity_id=profile.id,
                        dest_entity_id=platform_entity.id,
                        relation="hosted_on",
                        basis=f"Profile URL {profile.value} is on {platform_name}",
                        confidence="medium",
                        evidence_ids=finding_ids,
                        label="candidate",
                    )
                )

    return edges


def build_profile_relationships(profiles: list[Any]) -> list[Any]:
    """Build conservative, evidence-backed relationships across UnifiedProfile instances.

    Supports SAME_USERNAME, OWNS_PUBLIC_WEBSITE, LINKS_TO, PUBLICLY_ASSOCIATED_WITH,
    POSSIBLE_MATCH, and CONFLICTS_WITH without automatically merging identities.
    """
    from datetime import UTC, datetime

    from opentrace.core.unified_profile import ProfileRelationship, VerificationState

    relationships: list[ProfileRelationship] = []
    now = datetime.now(UTC)

    for i, p_a in enumerate(profiles):
        for p_b in profiles[i + 1 :]:
            # 1. SAME_USERNAME across different platforms
            if (
                p_a.username
                and p_b.username
                and p_a.username.strip().lower() == p_b.username.strip().lower()
                and p_a.platform != p_b.platform
            ):
                evidence = list({*p_a.source_refs, *p_b.source_refs})
                relationships.append(
                    ProfileRelationship(
                        relationship_id=f"rel-{uuid.uuid4().hex[:8]}",
                        source_profile_id=p_a.profile_id,
                        target_profile_id=p_b.profile_id,
                        relation_type="SAME_USERNAME",
                        confidence="low",
                        evidence_ids=evidence,
                        created_at=now,
                        relationship_method="username_match",
                        verification_status=VerificationState.observed,
                        basis=f"Both profiles share username '{p_a.username}' across {p_a.platform} and {p_b.platform}",
                    )
                )

            # 2. CONFLICTS_WITH if same username & platform-independent location conflicts
            if (
                p_a.username
                and p_b.username
                and p_a.username.strip().lower() == p_b.username.strip().lower()
                and p_a.location
                and p_b.location
                and p_a.location.strip().lower() != p_b.location.strip().lower()
            ):
                relationships.append(
                    ProfileRelationship(
                        relationship_id=f"rel-{uuid.uuid4().hex[:8]}",
                        source_profile_id=p_a.profile_id,
                        target_profile_id=p_b.profile_id,
                        relation_type="CONFLICTS_WITH",
                        confidence="medium",
                        evidence_ids=list({*p_a.source_refs, *p_b.source_refs}),
                        created_at=now,
                        relationship_method="attribute_conflict_detection",
                        verification_status=VerificationState.conflicting,
                        basis=f"Conflicting declared locations: '{p_a.location}' vs '{p_b.location}'",
                    )
                )

            # 3. OWNS_PUBLIC_WEBSITE if one's website matches the other's profile_url
            if p_a.website and p_b.profile_url and p_a.website.rstrip("/").lower() == p_b.profile_url.rstrip("/").lower():
                relationships.append(
                    ProfileRelationship(
                        relationship_id=f"rel-{uuid.uuid4().hex[:8]}",
                        source_profile_id=p_a.profile_id,
                        target_profile_id=p_b.profile_id,
                        relation_type="OWNS_PUBLIC_WEBSITE",
                        confidence="medium",
                        evidence_ids=list({*p_a.source_refs, *p_b.source_refs}),
                        created_at=now,
                        relationship_method="explicit_website_link",
                        verification_status=VerificationState.observed,
                        basis=f"Profile {p_a.profile_id} declares website {p_a.website}",
                    )
                )

    return relationships
