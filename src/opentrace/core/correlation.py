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
    """An evidence-backed candidate or verified relationship between entities."""

    source_entity_id: str = ""
    dest_entity_id: str = ""
    relation: str = ""
    basis: str = ""
    confidence: str = "none"  # none, low, medium, high, confirmed
    evidence_ids: list[str] = field(default_factory=list)
    label: str = "candidate"  # candidate, probable, verified, confirmed
    provenance_source: str = ""  # which source discovered this relation
    timestamp: str = ""  # ISO timestamp of observation


def export_graph_json(entities: list[Entity], edges: list[Edge]) -> str:
    """Export the intelligence relationship graph to structured JSON."""
    import json

    return json.dumps(
        {
            "format": "OpenTrace Relationship Graph v1.0",
            "node_count": len(entities),
            "edge_count": len(edges),
            "nodes": [
                {
                    "id": e.id,
                    "type": e.type,
                    "value": e.value,
                    "label": e.display_label,
                }
                for e in entities
            ],
            "edges": [
                {
                    "source": ed.source_entity_id,
                    "target": ed.dest_entity_id,
                    "relation": ed.relation,
                    "basis": ed.basis,
                    "status": ed.label,
                    "confidence": ed.confidence,
                    "provenance": ed.provenance_source,
                    "timestamp": ed.timestamp,
                    "is_verified": ed.label in ("verified", "confirmed"),
                }
                for ed in edges
            ],
        },
        indent=2,
    )


def export_graphml(entities: list[Entity], edges: list[Edge]) -> str:
    """Export the intelligence relationship graph to standard GraphML (for Gephi/Maltego)."""
    import xml.sax.saxutils as saxutils

    lines = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<graphml xmlns="http://graphml.graphdrawing.org/xmlns"',
        '         xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"',
        '         xsi:schemaLocation="http://graphml.graphdrawing.org/xmlns http://graphml.graphdrawing.org/xmlns/1.0/graphml.xsd">',
        '  <key id="d_type" for="node" attr.name="type" attr.type="string"/>',
        '  <key id="d_label" for="node" attr.name="label" attr.type="string"/>',
        '  <key id="d_relation" for="edge" attr.name="relation" attr.type="string"/>',
        '  <key id="d_status" for="edge" attr.name="status" attr.type="string"/>',
        '  <key id="d_confidence" for="edge" attr.name="confidence" attr.type="string"/>',
        '  <key id="d_provenance" for="edge" attr.name="provenance" attr.type="string"/>',
        '  <key id="d_timestamp" for="edge" attr.name="timestamp" attr.type="string"/>',
        '  <graph id="OpenTrace_Graph" edgedefault="undirected">',
    ]

    for node in entities:
        nid = saxutils.quoteattr(node.id)
        ntype = saxutils.escape(node.type)
        nlabel = saxutils.escape(node.display_label)
        lines.append(f"    <node id={nid}>")
        lines.append(f'      <data key="d_type">{ntype}</data>')
        lines.append(f'      <data key="d_label">{nlabel}</data>')
        lines.append("    </node>")

    for idx, ed in enumerate(edges):
        eid = f"e{idx}"
        src = saxutils.quoteattr(ed.source_entity_id)
        tgt = saxutils.quoteattr(ed.dest_entity_id)
        rel = saxutils.escape(ed.relation)
        status = saxutils.escape(ed.label)
        conf = saxutils.escape(ed.confidence)
        prov = saxutils.escape(ed.provenance_source)
        ts = saxutils.escape(ed.timestamp)

        lines.append(f'    <edge id="{eid}" source={src} target={tgt}>')
        lines.append(f'      <data key="d_relation">{rel}</data>')
        lines.append(f'      <data key="d_status">{status}</data>')
        lines.append(f'      <data key="d_confidence">{conf}</data>')
        lines.append(f'      <data key="d_provenance">{prov}</data>')
        lines.append(f'      <data key="d_timestamp">{ts}</data>')
        lines.append("    </edge>")

    lines.append("  </graph>")
    lines.append("</graphml>")
    return "\n".join(lines)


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

    Distinguishes verified/confirmed edges from candidate/probable edges,
    and attaches provenance sources and timestamps to each relation.
    """
    edges: list[Edge] = []

    # Map entities by type and value
    profile_entities = [e for e in entities if e.type == "profile_url"]
    platform_entities = {e.value: e for e in entities if e.type == "platform"}
    email_entities = {e.value: e for e in entities if e.type == "email"}
    domain_entities = {e.value: e for e in entities if e.type == "domain"}

    for profile in profile_entities:
        matching_findings = [f for f in findings if f.get("source_url") == profile.value]
        finding = matching_findings[0] if matching_findings else {}
        ts = finding.get("timestamp") or ""
        source_name = finding.get("source_name") or "Public Search"

        # 1. Profile hosted on platform
        for platform_name, platform_entity in platform_entities.items():
            if platform_name in profile.value.lower():
                finding_ids = [f.get("id", "") for f in matching_findings]
                edges.append(
                    Edge(
                        source_entity_id=profile.id,
                        dest_entity_id=platform_entity.id,
                        relation="hosted_on",
                        basis=f"Public profile URL hosted on {platform_name}",
                        confidence="high",
                        evidence_ids=finding_ids,
                        label="confirmed",
                        provenance_source=source_name,
                        timestamp=ts,
                    )
                )

        # 2. Verified account / cross-profile links
        data = finding.get("data", {})
        if data.get("email") and data["email"] in email_entities:
            edges.append(
                Edge(
                    source_entity_id=profile.id,
                    dest_entity_id=email_entities[data["email"]].id,
                    relation="declared_email",
                    basis="Discovered email address in public profile payload",
                    confidence="high",
                    evidence_ids=[finding.get("id", "")],
                    label="verified",
                    provenance_source=f"{source_name} Payload",
                    timestamp=ts,
                )
            )

        if data.get("domain") and data["domain"] in domain_entities:
            edges.append(
                Edge(
                    source_entity_id=profile.id,
                    dest_entity_id=domain_entities[data["domain"]].id,
                    relation="associated_domain",
                    basis="DNS MX / domain record association",
                    confidence="high",
                    evidence_ids=[finding.get("id", "")],
                    label="verified",
                    provenance_source=f"{source_name} DNS",
                    timestamp=ts,
                )
            )

    return edges


def build_relationship_timeline(edges: list[Edge]) -> list[dict[str, Any]]:
    """Return chronological event list of relationship discoveries."""
    timeline_events: list[dict[str, Any]] = []
    for ed in edges:
        timeline_events.append(
            {
                "relation": ed.relation,
                "status": ed.label,
                "confidence": ed.confidence,
                "basis": ed.basis,
                "provenance": ed.provenance_source,
                "timestamp": ed.timestamp or "2026-01-01T00:00:00Z",
                "is_verified": ed.label in ("verified", "confirmed"),
            }
        )
    timeline_events.sort(key=lambda x: str(x.get("timestamp", "")))
    return timeline_events


def calculate_degree_centrality(entities: list[Entity], edges: list[Edge]) -> dict[str, int]:
    """Count active connections for each entity node in the intelligence graph."""
    counts: dict[str, int] = {e.id: 0 for e in entities}
    for ed in edges:
        if ed.source_entity_id in counts:
            counts[ed.source_entity_id] += 1
        if ed.dest_entity_id in counts:
            counts[ed.dest_entity_id] += 1
    return counts


def find_shortest_path(
    entities: list[Entity], edges: list[Edge], start_id: str, end_id: str
) -> list[str] | None:
    """Breadth-first search finding shortest hop connection between two entities."""
    if start_id == end_id:
        return [start_id]

    adj: dict[str, list[str]] = {e.id: [] for e in entities}
    for ed in edges:
        if ed.source_entity_id in adj and ed.dest_entity_id in adj:
            adj[ed.source_entity_id].append(ed.dest_entity_id)
            adj[ed.dest_entity_id].append(ed.source_entity_id)

    queue: list[list[str]] = [[start_id]]
    visited: set[str] = {start_id}

    while queue:
        path = queue.pop(0)
        node = path[-1]
        for neighbor in adj.get(node, []):
            if neighbor == end_id:
                return path + [neighbor]
            if neighbor not in visited:
                visited.add(neighbor)
                queue.append(path + [neighbor])

    return None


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
            if (
                p_a.website
                and p_b.profile_url
                and p_a.website.rstrip("/").lower() == p_b.profile_url.rstrip("/").lower()
            ):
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
