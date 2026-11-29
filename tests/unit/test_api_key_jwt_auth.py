"""Unit tests for SEC-03: Disambiguation and coexistence of JWT and API Key authentication."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from httpx import ASGITransport, AsyncClient

from opentrace.api.app import create_app
from opentrace.api.dependencies import get_app_settings, get_storage, reset_dependencies
from opentrace.config import Settings
from opentrace.core.auth import create_access_token, hash_password
from opentrace.storage.memory import MemoryStorage


@pytest.fixture
def auth_setup():
    reset_dependencies()
    storage = MemoryStorage()
    return storage


@pytest.mark.asyncio
async def test_sec_03_api_key_only_success_and_failure(auth_setup: MemoryStorage) -> None:
    """When only API key is configured, X-API-Key and legacy Bearer <key> succeed; missing/invalid fail."""
    test_settings = Settings(
        api_key="secret-api-key-12345",
        require_auth=False,
    )
    app = create_app()
    app.state.settings = test_settings
    app.dependency_overrides[get_app_settings] = lambda: test_settings
    app.dependency_overrides[get_storage] = lambda: auth_setup

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        # 1. No credentials -> 401
        res_no_auth = await client.get("/api/v1/modules")
        assert res_no_auth.status_code == 401
        assert "missing API key" in res_no_auth.json()["error"]

        # 2. Invalid X-API-Key -> 401
        res_bad_key = await client.get("/api/v1/modules", headers={"X-API-Key": "wrong-key"})
        assert res_bad_key.status_code == 401
        assert "invalid API key" in res_bad_key.json()["error"]

        # 3. Valid X-API-Key -> 200
        res_good_key = await client.get(
            "/api/v1/modules", headers={"X-API-Key": "secret-api-key-12345"}
        )
        assert res_good_key.status_code == 200

        # 4. Legacy Bearer <API_KEY> -> 200
        res_legacy = await client.get(
            "/api/v1/modules",
            headers={"Authorization": "Bearer secret-api-key-12345"},
        )
        assert res_legacy.status_code == 200


@pytest.mark.asyncio
async def test_sec_03_mixed_mode_jwt_and_api_key(auth_setup: MemoryStorage) -> None:
    """In mixed mode (API key set AND require_auth=True), both JWT users and API key clients authenticate."""
    test_settings = Settings(
        api_key="service-api-key-777",
        require_auth=True,
        jwt_secret="strong_test_secret_for_jwt_auth_testing_12345",
    )
    app = create_app()
    app.state.settings = test_settings
    app.dependency_overrides[get_app_settings] = lambda: test_settings
    app.dependency_overrides[get_storage] = lambda: auth_setup

    # Create a user in storage
    user_id = "analyst-user-id"
    await auth_setup.create_user(
        {
            "id": user_id,
            "email": "analyst@example.com",
            "hashed_password": hash_password("Password123!"),
            "name": "Lead Analyst",
            "role": "user",
            "is_active": True,
            "created_at": datetime.now(UTC).isoformat(),
            "updated_at": datetime.now(UTC).isoformat(),
        }
    )

    valid_jwt = create_access_token(
        subject=user_id,
        email="analyst@example.com",
        role="user",
    )

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        # 1. Web dashboard user with JWT Bearer token succeeds
        res_jwt = await client.get(
            "/api/v1/investigations",
            headers={"Authorization": f"Bearer {valid_jwt}"},
        )
        assert res_jwt.status_code == 200

        # 2. Automation client with X-API-Key succeeds
        res_api_key = await client.get(
            "/api/v1/investigations",
            headers={"X-API-Key": "service-api-key-777"},
        )
        assert res_api_key.status_code == 200

        # 3. Invalid JWT token fails with 401
        res_invalid_jwt = await client.get(
            "/api/v1/investigations",
            headers={"Authorization": "Bearer invalid.jwt.token"},
        )
        assert res_invalid_jwt.status_code == 401

        # 4. Wrong API key fails with 401
        res_wrong_key = await client.get(
            "/api/v1/investigations",
            headers={"X-API-Key": "wrong-key"},
        )
        assert res_wrong_key.status_code == 401


@pytest.mark.asyncio
async def test_sec_03_jwt_only_mode(auth_setup: MemoryStorage) -> None:
    """When API key is None, middleware passes through and routes enforce JWT."""
    test_settings = Settings(
        api_key=None,
        require_auth=True,
        jwt_secret="strong_test_secret_for_jwt_auth_testing_12345",
    )
    app = create_app()
    app.state.settings = test_settings
    app.dependency_overrides[get_app_settings] = lambda: test_settings
    app.dependency_overrides[get_storage] = lambda: auth_setup

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        # Public health endpoint works without auth
        res_health = await client.get("/health")
        assert res_health.status_code == 200

        # Protected investigations endpoint requires JWT
        res_inv = await client.get("/api/v1/investigations")
        assert res_inv.status_code == 401
