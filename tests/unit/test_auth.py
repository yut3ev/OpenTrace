"""Unit tests for authentication, password hashing, JWT tokens, and account routes."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from httpx import ASGITransport, AsyncClient

from opentrace.api.app import create_app
from opentrace.api.dependencies import get_storage, reset_dependencies
from opentrace.core.auth import (
    create_access_token,
    decode_access_token,
    generate_reset_token,
    hash_password,
    hash_token,
    verify_password,
)
from opentrace.storage.memory import MemoryStorage


def test_password_hashing() -> None:
    """Verify bcrypt hashing and validation."""
    pwd = "super-secret-password-123"
    hashed = hash_password(pwd)
    assert hashed != pwd
    assert verify_password(pwd, hashed) is True
    assert verify_password("wrong-password", hashed) is False


def test_jwt_lifecycle() -> None:
    """Verify JWT token encoding, subject retrieval, and decoding."""
    token = create_access_token(subject="user-123", email="osint@example.com", role="user")
    payload = decode_access_token(token)
    assert payload["sub"] == "user-123"
    assert payload["email"] == "osint@example.com"
    assert payload["role"] == "user"
    assert "exp" in payload


@pytest.mark.asyncio
async def test_auth_routes_end_to_end() -> None:
    """Test full registration, login, profile, and account deletion lifecycle."""
    reset_dependencies()
    storage = MemoryStorage()
    app = create_app()
    app.dependency_overrides[get_storage] = lambda: storage

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        # 1. Register new user
        reg_payload = {
            "email": "investigator@example.com",
            "password": "Password123!",
            "name": "OSINT Analyst",
        }
        res_reg = await client.post("/api/v1/auth/register", json=reg_payload)
        assert res_reg.status_code == 201
        data_reg = res_reg.json()
        assert "access_token" in data_reg
        token = data_reg["access_token"]
        user_id = data_reg["user"]["id"]
        assert data_reg["user"]["email"] == "investigator@example.com"
        assert data_reg["user"]["name"] == "OSINT Analyst"

        # 2. Duplicate registration should return 409 Conflict
        res_dup = await client.post("/api/v1/auth/register", json=reg_payload)
        assert res_dup.status_code == 409

        # 3. Login with credentials
        login_payload = {
            "email": "investigator@example.com",
            "password": "Password123!",
        }
        res_login = await client.post("/api/v1/auth/login", json=login_payload)
        assert res_login.status_code == 200
        data_login = res_login.json()
        assert data_login["access_token"] is not None

        # 4. Login with bad password returns 401
        res_bad = await client.post(
            "/api/v1/auth/login",
            json={"email": "investigator@example.com", "password": "wrong-password"},
        )
        assert res_bad.status_code == 401

        # 5. Access profile with token
        headers = {"Authorization": f"Bearer {token}"}
        res_me = await client.get("/api/v1/auth/me", headers=headers)
        assert res_me.status_code == 200
        assert res_me.json()["id"] == user_id

        # 6. Update profile
        res_patch = await client.patch(
            "/api/v1/auth/me",
            headers=headers,
            json={"name": "Senior Investigator", "preferences": {"dark_mode": True}},
        )
        assert res_patch.status_code == 200
        assert res_patch.json()["name"] == "Senior Investigator"
        assert res_patch.json()["preferences"]["dark_mode"] is True

        # 7. Change password
        res_pwd = await client.post(
            "/api/v1/auth/change-password",
            headers=headers,
            json={"current_password": "Password123!", "new_password": "NewSecretPassword456!"},
        )
        assert res_pwd.status_code == 200

        # Login with old password fails
        res_old = await client.post("/api/v1/auth/login", json=login_payload)
        assert res_old.status_code == 401

        # Login with new password succeeds
        res_new = await client.post(
            "/api/v1/auth/login",
            json={"email": "investigator@example.com", "password": "NewSecretPassword456!"},
        )
        assert res_new.status_code == 200
        new_token = res_new.json()["access_token"]

        # 8. Password reset flow (SEC-01: No token leakage in public API)
        res_forgot = await client.post(
            "/api/v1/auth/forgot-password",
            json={"email": "investigator@example.com"},
        )
        assert res_forgot.status_code == 200
        assert "reset_token" not in res_forgot.json()
        assert "password reset instructions have been sent" in res_forgot.json()["message"]

        # Backend safely stores hashed token; simulate reset using issued token
        test_reset_token = generate_reset_token()
        t_hash = hash_token(test_reset_token)
        await storage.create_password_reset(
            {
                "token_hash": t_hash,
                "user_id": user_id,
                "expires_at": (datetime.now(UTC) + timedelta(hours=1)).isoformat(),
                "used": False,
            }
        )

        res_reset = await client.post(
            "/api/v1/auth/reset-password",
            json={"token": test_reset_token, "new_password": "FinalPassword789!"},
        )
        assert res_reset.status_code == 200

        # 9. Delete account
        del_headers = {"Authorization": f"Bearer {new_token}"}
        res_del = await client.delete("/api/v1/auth/me", headers=del_headers)
        assert res_del.status_code == 200
        assert res_del.json()["deleted"] is True

        # Profile access now fails
        res_gone = await client.get("/api/v1/auth/me", headers=del_headers)
        assert res_gone.status_code == 401


@pytest.mark.asyncio
async def test_sec_01_no_reset_token_leakage_and_no_enumeration() -> None:
    """SEC-01 Regression: Ensure forgot-password never leaks tokens and returns identical responses."""
    reset_dependencies()
    test_storage = MemoryStorage()
    app = create_app()
    app.dependency_overrides[get_storage] = lambda: test_storage

    # Create an existing user
    await test_storage.create_user(
        {
            "id": "existing-user",
            "email": "registered@example.com",
            "hashed_password": hash_password("Secret123!"),
            "name": "Registered User",
            "role": "user",
            "is_active": True,
            "created_at": datetime.now(UTC).isoformat(),
            "updated_at": datetime.now(UTC).isoformat(),
        }
    )

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        # 1. Request for existing user
        res_existing = await client.post(
            "/api/v1/auth/forgot-password",
            json={"email": "registered@example.com"},
        )
        assert res_existing.status_code == 200
        data_existing = res_existing.json()
        assert "reset_token" not in data_existing
        assert "token" not in data_existing
        assert "password reset instructions have been sent" in data_existing["message"]

        # 2. Request for non-existing user
        res_non_existing = await client.post(
            "/api/v1/auth/forgot-password",
            json={"email": "nonexistent_ghost@example.com"},
        )
        assert res_non_existing.status_code == 200
        data_non_existing = res_non_existing.json()
        assert "reset_token" not in data_non_existing
        assert "token" not in data_non_existing

        # Responses must be structurally identical (no enumeration oracle)
        assert data_existing == data_non_existing
