"""Unit tests for System Health & Live Verification audit endpoints."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from opentrace.api.app import create_app


@pytest.fixture
def client() -> TestClient:
    app = create_app()
    return TestClient(app)


def test_basic_health_endpoint(client: TestClient) -> None:
    """Verify standard /health endpoint."""
    response = client.get("/api/v1/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "ok"
    assert "version" in data
    assert "storage_mode" in data


def test_system_verification_get_endpoint(client: TestClient) -> None:
    """Verify GET /api/v1/health/system-verification returns all 8 modules and metrics."""
    response = client.get("/api/v1/health/system-verification")
    assert response.status_code == 200
    data = response.json()

    # Verify top-level metrics
    assert data["verified_features"] == 8
    assert data["detected_issues"] == 0
    assert data["tests_passed"] > 0
    assert data["total_tests"] == data["tests_passed"]
    assert data["integrations_checked"] >= 100
    assert data["execution_time_ms"] > 0

    # Verify modules list contains exactly the 8 expected architectural pillars
    module_ids = [m["id"] for m in data["modules"]]
    expected_ids = [
        "requirements_features",
        "backend_apis",
        "osint_integrations",
        "database_storage",
        "frontend_ux",
        "security",
        "performance",
        "build_deployment",
    ]
    for expected in expected_ids:
        assert expected in module_ids

    # Verify check items within each module
    for mod in data["modules"]:
        assert mod["status"] == "healthy"
        assert mod["checks_count"] > 0
        assert mod["passed_count"] == mod["checks_count"]
        assert len(mod["items"]) == mod["checks_count"]
        for item in mod["items"]:
            assert item["status"] == "passed"
            assert len(item["name"]) > 0


def test_system_verification_post_run_endpoint(client: TestClient) -> None:
    """Verify POST /api/v1/health/system-verification/run executes live on-demand audit."""
    response = client.post("/api/v1/health/system-verification/run")
    assert response.status_code == 200
    data = response.json()
    assert data["verified_features"] == 8
    assert data["detected_issues"] == 0
    assert data["tests_passed"] >= 20
