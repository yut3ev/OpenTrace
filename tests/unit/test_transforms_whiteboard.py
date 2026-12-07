"""Unit tests for Maltego-style Single-Node OSINT Transforms API."""

from __future__ import annotations

from fastapi.testclient import TestClient

from opentrace.api.app import app


def test_transforms_catalog_lists_all_entity_types() -> None:
    client = TestClient(app)
    resp = client.get("/api/v1/transforms/catalog")
    assert resp.status_code == 200
    cat = resp.json()["catalog"]
    for key in ("username", "email", "phone", "domain", "ip", "name"):
        assert key in cat
        assert len(cat[key]) >= 1


def test_run_single_node_transform_spawns_discovered_nodes() -> None:
    client = TestClient(app)
    # Run offline fast transform: email.alias_relay_detector on a Gmail dot+tag address
    resp = client.post(
        "/api/v1/transforms/run",
        json={
            "entity_type": "email",
            "value": "j.o.h.n+work@gmail.com",
            "module_id": "email.alias_relay_detector",
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["module_id"] == "email.alias_relay_detector"
    assert body["findings_count"] == 1
    vals = {(n["type"], n["value"]) for n in body["discovered_nodes"]}
    assert ("email", "john@gmail.com") in vals

    # Invalid module returns 404
    miss = client.post(
        "/api/v1/transforms/run",
        json={"entity_type": "email", "value": "a@b.com", "module_id": "nonexistent.mod"},
    )
    assert miss.status_code == 404

    # Mismatched entity type returns 400
    bad = client.post(
        "/api/v1/transforms/run",
        json={
            "entity_type": "phone",
            "value": "+15551234567",
            "module_id": "email.alias_relay_detector",
        },
    )
    assert bad.status_code == 400
