"""Unit tests for entity extraction, edge correlation, and deduplication."""

from opentrace.core.correlation import (
    Edge,
    Entity,
    build_edges,
    build_relationship_timeline,
    calculate_degree_centrality,
    export_graph_json,
    export_graphml,
    extract_entities,
    find_shortest_path,
)
from opentrace.core.deduplication import deduplicate_findings


def test_extract_entities_from_findings():
    findings = [
        {
            "id": "f1",
            "module_id": "username.github",
            "target_type": "username",
            "status": "found",
            "source_name": "GitHub",
            "source_url": "https://github.com/octocat",
            "data": {"login": "octocat"},
        },
        {
            "id": "f2",
            "module_id": "email.dns",
            "target_type": "email",
            "status": "info",
            "source_name": "DNS",
            "source_url": "dns://example.com/MX",
            "data": {"domain": "example.com"},
        },
    ]

    entities = extract_entities(findings)
    types = {e.type for e in entities}
    assert "platform" in types
    assert "profile_url" in types
    assert "domain" in types


def test_build_edges_conservative():
    findings = [
        {
            "id": "f1",
            "module_id": "username.github",
            "target_type": "username",
            "status": "found",
            "source_url": "https://github.com/octocat",
        }
    ]
    entities = extract_entities(findings)
    edges = build_edges(entities, findings)

    # Edge between profile_url and github platform
    assert len(edges) >= 1
    edge = edges[0]
    assert edge.relation == "hosted_on"
    assert edge.label in ("candidate", "confirmed")
    assert "f1" in edge.evidence_ids


def test_deduplicate_findings_preserves_provenance():
    findings = [
        {
            "module_id": "username.github",
            "target_type": "username",
            "status": "found",
            "source_url": "https://github.com/octocat",
            "evidence": "Evidence A",
        },
        {
            "module_id": "username.github",
            "target_type": "username",
            "status": "found",
            "source_url": "https://github.com/octocat",
            "evidence": "Evidence B",
        },
    ]

    deduped = deduplicate_findings(findings)
    assert len(deduped) == 1
    # Evidence merged, not lost
    assert "Evidence A" in deduped[0]["evidence"]
    assert "Evidence B" in deduped[0]["evidence"]


def test_degree_centrality_and_shortest_path():
    e1 = Entity(id="ent_1", type="username", value="target_alice")
    e2 = Entity(id="ent_2", type="platform", value="github")
    e3 = Entity(id="ent_3", type="email", value="alice@example.com")

    edges = [
        Edge(source_entity_id="ent_1", dest_entity_id="ent_2", relation="has_account"),
        Edge(source_entity_id="ent_2", dest_entity_id="ent_3", relation="declared_email"),
    ]

    centrality = calculate_degree_centrality([e1, e2, e3], edges)
    assert centrality["ent_2"] == 2  # Hub node
    assert centrality["ent_1"] == 1
    assert centrality["ent_3"] == 1

    path = find_shortest_path([e1, e2, e3], edges, "ent_1", "ent_3")
    assert path == ["ent_1", "ent_2", "ent_3"]


def test_graph_exports_and_timeline():
    e1 = Entity(id="ent_1", type="username", value="analyst_target", display_label="analyst_target")
    e2 = Entity(id="ent_2", type="platform", value="github", display_label="GitHub")
    edge = Edge(
        source_entity_id="ent_1",
        dest_entity_id="ent_2",
        relation="hosted_on",
        basis="Verified public profile",
        label="verified",
        confidence="high",
        provenance_source="GitHub API",
        timestamp="2026-10-15T12:00:00Z",
    )

    # JSON export
    graph_json = export_graph_json([e1, e2], [edge])
    assert '"format": "OpenTrace Relationship Graph v1.0"' in graph_json
    assert '"is_verified": true' in graph_json
    assert '"provenance": "GitHub API"' in graph_json

    # GraphML export
    graphml = export_graphml([e1, e2], [edge])
    assert "<graphml" in graphml
    assert '<node id="ent_1">' in graphml
    assert '<edge id="e0" source="ent_1" target="ent_2">' in graphml
    assert '<data key="d_status">verified</data>' in graphml

    # Relationship timeline
    timeline = build_relationship_timeline([edge])
    assert len(timeline) == 1
    assert timeline[0]["relation"] == "hosted_on"
    assert timeline[0]["is_verified"] is True
    assert timeline[0]["provenance"] == "GitHub API"

